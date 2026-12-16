package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/client"
	"github.com/certforge-llc/certforge-discovery/internal/config"
)

type livePost struct {
	RunID   string                  `json:"run_id"`
	Results []client.LiveHostResult `json:"results"`
	Done    bool                    `json:"done"`
}

// A live check run checks every host it was given on the ports CertGov named,
// posts results in batches of 50, and closes the run with done=true.
func TestRunLiveCheckBatchesAndCloses(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x5eed), Subject: pkix.Name{CommonName: "live.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	app.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	app.StartTLS()
	defer app.Close()
	_, port, _ := net.SplitHostPort(app.Listener.Addr().String())

	// A port with nothing listening.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, closedPort, _ := net.SplitHostPort(l.Addr().String())
	l.Close()

	var mu sync.Mutex
	var posts []livePost
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/discovery/live-check" {
			var p livePost
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Error(err)
			}
			mu.Lock()
			posts = append(posts, p)
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer api.Close()

	hosts := make([]string, 0, 61)
	for i := 0; i < 60; i++ {
		hosts = append(hosts, "127.0.0.1")
	}
	hosts = append(hosts, "no-such-host.invalid")
	no := false
	work := &client.LiveCheckWork{RunID: "run-1", Hosts: hosts, Ports: []string{closedPort, port}, HTTPProbe: &no}
	opts := scanOpts{cfg: &config.Config{CertForgeURL: api.URL, APIKey: "k"}, noPQC: true, noFingerprint: true}
	c, err := newClient(opts.cfg)
	if err != nil {
		t.Fatal(err)
	}
	runLiveCheck(context.Background(), c, work, opts)

	if len(posts) != 2 {
		t.Fatalf("posts: %d, want 2 (a batch of 50 and the closing one)", len(posts))
	}
	if posts[0].Done || len(posts[0].Results) != 50 || !posts[1].Done || len(posts[1].Results) != 11 {
		t.Errorf("batches: first done=%v n=%d, last done=%v n=%d", posts[0].Done, len(posts[0].Results), posts[1].Done, len(posts[1].Results))
	}
	serving, unreachable := 0, 0
	for _, p := range posts {
		if p.RunID != "run-1" {
			t.Errorf("run id %q", p.RunID)
		}
		for _, r := range p.Results {
			switch r.Status {
			case "serving":
				serving++
				// The closed port comes first in the list, so the result is
				// the second port, the one that served a cert.
				if r.Serial == "" || r.Addr != net.JoinHostPort("127.0.0.1", port) {
					t.Errorf("serving result %+v", r)
				}
			case "unreachable":
				unreachable++
				if r.Host != "no-such-host.invalid" || r.Error == "" {
					t.Errorf("unreachable result %+v", r)
				}
			}
		}
	}
	if serving != 60 || unreachable != 1 {
		t.Errorf("serving=%d unreachable=%d", serving, unreachable)
	}
}

// A run cancelled mid-way (agent shutting down) does not close the run, so
// CertGov hands it out again.
func TestRunLiveCheckCancelledLeavesRunOpen(t *testing.T) {
	var done bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p livePost
		_ = json.NewDecoder(r.Body).Decode(&p)
		done = done || p.Done
		_, _ = w.Write([]byte(`{}`))
	}))
	defer api.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := scanOpts{cfg: &config.Config{CertForgeURL: api.URL, APIKey: "k"}, noPQC: true, noFingerprint: true}
	c, _ := newClient(opts.cfg)
	runLiveCheck(ctx, c, &client.LiveCheckWork{RunID: "r", Hosts: []string{"127.0.0.1", "127.0.0.1"}}, opts)
	if done {
		t.Error("cancelled run was closed")
	}
}

// The poll loop claims queued work and stops when the agent shuts down.
func TestLiveCheckLoopClaimsAndStops(t *testing.T) {
	claimed := make(chan struct{}, 4)
	var closed bool
	var mu sync.Mutex
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			claimed <- struct{}{}
			_, _ = w.Write([]byte(`{"run_id":"loop-1","hosts":["no-such-host.invalid"]}`))
		case http.MethodPost:
			var p livePost
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			closed = closed || (p.Done && p.RunID == "loop-1")
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer api.Close()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		liveCheckLoop(ctx, scanOpts{cfg: &config.Config{CertForgeURL: api.URL, APIKey: "k"}, noPQC: true, noFingerprint: true})
		close(stopped)
	}()
	select {
	case <-claimed:
	case <-time.After(10 * time.Second):
		t.Fatal("loop never claimed work")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		c := closed
		mu.Unlock()
		if c || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop on cancel")
	}
	if !closed {
		t.Error("claimed run was not closed")
	}
}
