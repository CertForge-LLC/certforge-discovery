package main

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequestEnrollment(t *testing.T) {
	var got enrollRequest
	calls := 0
	answer := func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(enrollResponse{CertPEM: "cert", CAPEM: "ca", MTLSEndpoint: "h:8443"})
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(answer))
	defer srv.Close()
	dir := t.TempDir()
	file := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := file("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	req := enrollRequest{Token: "otp", CSRPEM: "csr", Label: "l"}

	if _, err := requestEnrollment(srv.URL, "", req); err == nil || !strings.Contains(err.Error(), "-ca <file>") || calls != 0 {
		t.Errorf("unknown CA: %v, %d calls", err, calls)
	}
	out, err := requestEnrollment(srv.URL+"/", ca, req)
	if err != nil || out.MTLSEndpoint != "h:8443" || got != req {
		t.Errorf("known CA: %+v, %v, server got %+v", out, err, got)
	}

	calls = 0
	redirect := httptest.NewServer(http.RedirectHandler(srv.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	for name, c := range map[string]struct{ url, ca, want string }{
		"http":       {"http://certgov.example.com", "", "https"},
		"no scheme":  {"certgov.example.com", "", "not a server address"},
		"missing CA": {srv.URL, filepath.Join(dir, "none"), "read the CA file"},
		"not a CA":   {srv.URL, file("bad.pem", []byte("x")), "no PEM certificate"},
		"a redirect": {redirect.URL, ca, "redirects to " + srv.URL},
	} {
		if _, err := requestEnrollment(c.url, c.ca, req); err == nil || !strings.Contains(err.Error(), c.want) || calls != 0 {
			t.Errorf("%s: %v, %d calls", name, err, calls)
		}
	}
}

func TestEnrollmentToken(t *testing.T) {
	for _, c := range []struct{ flag, env, in, want string }{
		{"f", "e", "i\n", "f"}, {"", "e", "i\n", "e"}, {"", "", " i \r\n", "i"}, {"", " ", "", ""},
	} {
		got, err := enrollmentToken(c.flag, c.env, strings.NewReader(c.in))
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%+v: %q, %v", c, got, err)
		}
	}
}
