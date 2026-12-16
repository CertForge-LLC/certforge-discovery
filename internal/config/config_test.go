package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMTLSEndpoint(t *testing.T) {
	cases := []struct {
		cfg  Config
		want string
	}{
		{Config{CertForgeURL: "https://app.certgov.app"}, "https://app.certgov.app:8443"},
		{Config{CertForgeURL: "https://app.certgov.app", MTLSPort: 8444}, "https://app.certgov.app:8444"},
		// The enrollment-time host wins over the dashboard URL.
		{Config{CertForgeURL: "https://app.certgov.app", MTLSHost: "usagent.certgov.app", MTLSPort: 8444}, "https://usagent.certgov.app:8444"},
		{Config{CertForgeURL: "https://app.certgov.app:443"}, "https://app.certgov.app:8443"},
		{Config{CertForgeURL: "http://localhost:8080"}, "https://localhost:8443"},
		// A trailing slash or a path used to end up in the host
		// ("https://app.certgov.app/:8443").
		{Config{CertForgeURL: "https://app.certgov.app/"}, "https://app.certgov.app:8443"},
		{Config{CertForgeURL: "https://certgov.internal:9000/certgov/"}, "https://certgov.internal:8443"},
		{Config{CertForgeURL: "https://[2001:db8::1]:8080"}, "https://[2001:db8::1]:8443"},
		{Config{CertForgeURL: "app.certgov.app"}, "https://app.certgov.app:8443"},
	}
	for _, c := range cases {
		if got := c.cfg.MTLSEndpoint(); got != c.want {
			t.Errorf("MTLSEndpoint(%+v) = %q, want %q", c.cfg, got, c.want)
		}
	}
}

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	t.Setenv("CG_TEST_KEY", "cc_secret")
	cfg, err := Load(write(t, "certforge_url: https://app.certgov.app/\napi_key: ${CG_TEST_KEY}\nk8s_namespaces: [a, b]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIKey != "cc_secret" {
		t.Errorf("env not expanded: %q", cfg.APIKey)
	}
	if cfg.CertForgeURL != "https://app.certgov.app" {
		t.Errorf("trailing slash kept: %q", cfg.CertForgeURL)
	}
	if cfg.PollInterval != 6*time.Hour {
		t.Errorf("default poll interval %v", cfg.PollInterval)
	}
	if strings.Join(cfg.K8sNamespaces, ",") != "a,b" {
		t.Errorf("namespaces %v", cfg.K8sNamespaces)
	}

	cfg, err = Load(write(t, "certforge_url: https://x\nclient_cert: /etc/c.pem\npoll_interval: 30m\n"))
	if err != nil || cfg.PollInterval != 30*time.Minute {
		t.Errorf("mTLS-only config: %v %+v", err, cfg)
	}

	for name, body := range map[string]string{
		"no url":        "api_key: k\n",
		"no credential": "certforge_url: https://x\n",
		"bad yaml":      "certforge_url: [\n",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestSaveRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested", "dir", "config.yaml")
	in := &Config{CertForgeURL: "https://app.certgov.app", ClientCertFile: "/c.pem", MTLSHost: "agent.example", MTLSPort: 8444,
		PollInterval: time.Hour, KnownInternalCAs: []InternalCAConfig{{Cert: "/ca.pem", Label: "Corp"}}}
	if err := Save(p, in); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// The file can hold an API key: only the owner may read it.
	if st.Mode().Perm() != 0600 {
		t.Errorf("config mode %v, want 0600", st.Mode().Perm())
	}
	out, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if out.MTLSEndpoint() != "https://agent.example:8444" || out.PollInterval != time.Hour || len(out.KnownInternalCAs) != 1 || out.KnownInternalCAs[0].Label != "Corp" {
		t.Errorf("round trip: %+v", out)
	}
}

func TestDefaultPath(t *testing.T) {
	if p := DefaultPath(); !strings.HasSuffix(p, filepath.Join(".certforge-discovery", "config.yaml")) {
		t.Errorf("DefaultPath = %q", p)
	}
}
