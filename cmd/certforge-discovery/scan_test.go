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
	"sync/atomic"
	"testing"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/client"
	"github.com/certforge-llc/certforge-discovery/internal/config"
)

// An agent scan of an internal endpoint identifies it with the same checks as
// the public scan, sends the result to CertGov, and follows the organization's
// HTTP probe switch.
func TestAgentScanSendsDevice(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "internal.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "BIGipServerpool_x", Value: "1.2.3"})
	}))
	app.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	app.StartTLS()
	defer app.Close()
	_, port, _ := net.SplitHostPort(app.Listener.Addr().String())

	setting := "" // the http_probe part of the config answer
	var got []client.Cert
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/discovery/config":
			_, _ = w.Write([]byte(`{"domains":[],"targets":[]` + setting + `}`))
		case "/api/v1/discovery/ingest":
			var p struct{ Certs []client.Cert }
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Error(err)
			}
			got = p.Certs
			_, _ = w.Write([]byte(`{"ingested":1}`))
		}
	}))
	defer api.Close()

	run := func(opts scanOpts) client.Cert {
		t.Helper()
		hits.Store(0)
		got = nil
		opts.cfg = &config.Config{CertForgeURL: api.URL, APIKey: "k", DisableHTTPProbe: opts.noHTTPProbe}
		opts.targets, opts.ports = []string{"127.0.0.1"}, port
		if _, err := runScan(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("ingested %d certs", len(got))
		}
		return got[0]
	}

	// Default and explicitly on.
	for _, setting = range []string{"", `,"http_probe":true`} {
		c := run(scanOpts{})
		if hits.Load() == 0 || c.Device == nil || len(c.Device.JARM) != 62 || c.PQC == nil {
			t.Fatalf("setting %q: %d requests, device %+v", setting, hits.Load(), c.Device)
		}
	}
	// Off for the organization: still identified, but without HTTP.
	setting = `,"http_probe":false`
	if c := run(scanOpts{}); hits.Load() != 0 || c.Device == nil {
		t.Errorf("org switch off: %d requests, device %+v", hits.Load(), c.Device)
	}
	// A local switch wins over the organization's.
	setting = `,"http_probe":true`
	if run(scanOpts{noHTTPProbe: true}); hits.Load() != 0 {
		t.Errorf("-no-http-probe: %d requests", hits.Load())
	}
	if c := run(scanOpts{noFingerprint: true}); hits.Load() != 0 || c.Device != nil {
		t.Errorf("-no-fingerprint: %d requests, device %+v", hits.Load(), c.Device)
	}
}
