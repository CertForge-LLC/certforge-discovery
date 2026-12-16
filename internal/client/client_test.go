package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type seen struct {
	Method, Path, Auth, Version, Poll, CT string
	Body                                  []byte
}

func fakeAPI(t *testing.T, reply map[string]string, status int) (*httptest.Server, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, seen{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Agent-Version"),
			r.Header.Get("X-Poll-Interval"), r.Header.Get("Content-Type"), b})
		if status != 0 {
			http.Error(w, "nope", status)
			return
		}
		_, _ = w.Write([]byte(reply[r.Method+" "+r.URL.Path]))
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func TestBearerClientRequests(t *testing.T) {
	srv, got := fakeAPI(t, map[string]string{
		"GET /api/v1/discovery/config":      `{"domains":[{"domain":"example.com","scan_local":true}],"targets":[{"target":"10.0.0.0/30","ports":"443"}],"http_probe":false}`,
		"POST /api/v1/discovery/ingest":     `{"ingested":2,"errors":1}`,
		"GET /api/v1/discovery/stats":       `{"discovered_certs":12,"org_id":"o1"}`,
		"GET /api/v1/discovery/live-check":  `{"run_id":"r1","hosts":["a.example"],"ports":["443","8443"]}`,
		"POST /api/v1/discovery/live-check": `{}`,
	}, 0)
	// A trailing slash on the URL must not produce "//api/..." paths.
	c := New(srv.URL+"/", "cc_key", "v1.2.3")
	c.SetPollInterval(3600)
	c.SetPollInterval(0) // 0 = leave unset; does not clear the earlier value

	cfg, err := c.GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Domains) != 1 || !cfg.Domains[0].ScanLocal || len(cfg.Targets) != 1 || cfg.HTTPProbe == nil || *cfg.HTTPProbe {
		t.Errorf("config %+v", cfg)
	}
	res, err := c.Ingest([]Cert{{Fingerprint: "AA", Source: "tls_scan"}, {Fingerprint: "BB"}})
	if err != nil || res.Ingested != 2 || res.Errors != 1 {
		t.Errorf("ingest %+v %v", res, err)
	}
	if st, err := c.GetStats(); err != nil || st.DiscoveredCerts != 12 {
		t.Errorf("stats %+v %v", st, err)
	}
	if err := c.MarkDomainScanned("example.com", "ok", ""); err != nil {
		t.Error(err)
	}
	if err := c.ClearCerts(); err != nil {
		t.Error(err)
	}
	work, err := c.ClaimLiveCheck()
	if err != nil || work.RunID != "r1" || len(work.Ports) != 2 {
		t.Errorf("claim %+v %v", work, err)
	}
	if err := c.PostLiveCheck("r1", []LiveHostResult{{Host: "a.example", Status: "serving"}}, true); err != nil {
		t.Error(err)
	}

	if len(*got) != 7 {
		t.Fatalf("requests: %d", len(*got))
	}
	for _, s := range *got {
		if strings.HasPrefix(s.Path, "//") {
			t.Errorf("double slash: %s", s.Path)
		}
		if s.Auth != "Bearer cc_key" || s.Version != "v1.2.3" || s.Poll != "3600" {
			t.Errorf("%s %s headers: auth=%q version=%q poll=%q", s.Method, s.Path, s.Auth, s.Version, s.Poll)
		}
		if s.Method == "POST" && s.CT != "application/json" {
			t.Errorf("%s content type %q", s.Path, s.CT)
		}
	}
	var ingest struct{ Certs []Cert }
	_ = json.Unmarshal((*got)[1].Body, &ingest)
	if len(ingest.Certs) != 2 || ingest.Certs[0].Fingerprint != "AA" {
		t.Errorf("ingest body %s", (*got)[1].Body)
	}
	var scanned map[string]string
	_ = json.Unmarshal((*got)[3].Body, &scanned)
	if scanned["domain"] != "example.com" || scanned["status"] != "ok" {
		t.Errorf("scanned body %s", (*got)[3].Body)
	}
	if (*got)[4].Method != "DELETE" || (*got)[4].Path != "/api/v1/discovery/certs" {
		t.Errorf("clear: %+v", (*got)[4])
	}
	var live struct {
		RunID   string `json:"run_id"`
		Done    bool
		Results []LiveHostResult
	}
	_ = json.Unmarshal((*got)[6].Body, &live)
	if live.RunID != "r1" || !live.Done || len(live.Results) != 1 {
		t.Errorf("live body %s", (*got)[6].Body)
	}
}

func TestClientErrorStatus(t *testing.T) {
	srv, _ := fakeAPI(t, nil, http.StatusForbidden)
	c := New(srv.URL, "", "")
	if _, err := c.GetConfig(); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("GET 403: %v", err)
	}
	if _, err := c.Ingest(nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("POST 403: %v", err)
	}
	if err := c.ClearCerts(); err == nil {
		t.Error("DELETE 403 accepted")
	}
	if _, err := ListRegions(srv.URL); err == nil {
		t.Error("regions 403 accepted")
	}
	// Unreachable server.
	srv.Close()
	if _, err := c.GetStats(); err == nil {
		t.Error("closed server: no error")
	}
}

func TestListRegions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("regions sent credentials")
		}
		_, _ = w.Write([]byte(`{"regions":[{"id":"us","name":"US","url":"https://app.certgov.app"},{"id":"eu","name":"EU","coming_soon":true}]}`))
	}))
	defer srv.Close()
	rs, err := ListRegions(srv.URL)
	if err != nil || len(rs) != 2 || rs[0].URL != "https://app.certgov.app" || !rs[1].ComingSoon {
		t.Errorf("regions %+v %v", rs, err)
	}
}

// pemFiles writes a CA, a server cert and a client cert/key to dir.
func pemFiles(t *testing.T, dir string) (ca *x509.Certificate, serverCert tls.Certificate, clientCert, clientKey, caFile string) {
	t.Helper()
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ = x509.ParseCertificate(caDER)
	caFile = write("ca.pem", "CERTIFICATE", caDER)

	sKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	sDER, _ := x509.CreateCertificate(rand.Reader, sT, ca, &sKey.PublicKey, caKey)
	serverCert = tls.Certificate{Certificate: [][]byte{sDER}, PrivateKey: sKey}

	cKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "agent-1"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cDER, _ := x509.CreateCertificate(rand.Reader, cT, ca, &cKey.PublicKey, caKey)
	clientCert = write("client.pem", "CERTIFICATE", cDER)
	kDER, _ := x509.MarshalECPrivateKey(cKey)
	clientKey = write("client.key", "EC PRIVATE KEY", kDER)
	return
}

// The mTLS client presents its cert, trusts the pinned server CA, sends no
// bearer token, and talks to the mTLS URL rather than the dashboard.
func TestMTLSClient(t *testing.T) {
	dir := t.TempDir()
	ca, serverCert, certFile, keyFile, caFile := pemFiles(t, dir)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	var peerCN, auth string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) > 0 {
			peerCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		auth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"discovered_certs":3}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	defer srv.Close()

	c, err := NewMTLS("https://dashboard.invalid", srv.URL+"/", certFile, keyFile, caFile, "v9")
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.GetStats()
	if err != nil || st.DiscoveredCerts != 3 {
		t.Fatalf("stats over mTLS: %+v %v", st, err)
	}
	if peerCN != "agent-1" || auth != "" {
		t.Errorf("peer CN %q, authorization %q", peerCN, auth)
	}

	// Without the pinned CA the self-signed server is not trusted.
	c2, err := NewMTLS("", srv.URL, certFile, keyFile, "", "v9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.GetStats(); err == nil {
		t.Error("untrusted server accepted without server_ca")
	}

	if _, err := NewMTLS("", srv.URL, filepath.Join(dir, "missing.pem"), keyFile, caFile, ""); err == nil {
		t.Error("missing client cert accepted")
	}
	if _, err := NewMTLS("", srv.URL, certFile, keyFile, filepath.Join(dir, "missing-ca.pem"), ""); err == nil {
		t.Error("missing server CA accepted")
	}
	junk := filepath.Join(dir, "junk.pem")
	_ = os.WriteFile(junk, []byte("not a cert"), 0600)
	if _, err := NewMTLS("", srv.URL, certFile, keyFile, junk, ""); err == nil {
		t.Error("server CA without certs accepted")
	}
}
