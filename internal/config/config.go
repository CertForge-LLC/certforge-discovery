package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// InternalCAConfig identifies a private CA cert so discovered certs can be
// classified as internal vs external.
type InternalCAConfig struct {
	Cert  string `yaml:"cert"`  // path to PEM CA certificate
	Label string `yaml:"label"` // optional friendly name shown in CertForge
}

// Config is loaded from the config file (default: ~/.certforge-discovery/config.yaml).
type Config struct {
	CertForgeURL     string             `yaml:"certforge_url"`      // e.g. https://app.certgovernance.app
	APIKey           string             `yaml:"api_key"`            // bearer token (legacy; superseded by mTLS cert)
	MTLSPort         int                `yaml:"mtls_port"`          // CertForge mTLS port (default 8443)
	MTLSHost         string             `yaml:"mtls_host"`          // direct-DNS hostname for mTLS (e.g. usagent.certgov.app); overrides host from CertForgeURL
	ClientCertFile   string             `yaml:"client_cert"`        // path to mTLS client cert PEM (from enroll)
	ClientKeyFile    string             `yaml:"client_key"`         // path to mTLS client key PEM (from enroll)
	ServerCAFile     string             `yaml:"server_ca"`          // path to CertForge client CA PEM (from enroll)
	PollInterval     time.Duration      `yaml:"poll_interval"`      // how often agent re-scans; default 6h
	ScanLocal        bool               `yaml:"scan_local"`         // scan local filesystem for cert files
	StoragePaths     []string           `yaml:"storage_paths"`      // additional filesystem paths to scan
	ScanK8s          bool               `yaml:"scan_k8s"`           // scan Kubernetes TLS secrets
	KubeConfig       string             `yaml:"kubeconfig"`         // path to kubeconfig; empty = in-cluster
	K8sNamespaces    []string           `yaml:"k8s_namespaces"`     // namespaces to scan; empty = all
	KnownInternalCAs []InternalCAConfig `yaml:"known_internal_cas"` // optional: classify certs signed by these CAs
	DisablePQCProbe  bool               `yaml:"disable_pqc_probe"`  // skip post-quantum (ML-KEM) readiness handshakes
	PQCMLDSA         bool               `yaml:"pqc_mldsa"`          // also probe whether endpoints accept ML-DSA signatures

	DisableFingerprint bool `yaml:"disable_fingerprint"` // don't identify the device or application behind each endpoint
	DisableHTTPProbe   bool `yaml:"disable_http_probe"`  // identify it without sending HTTP requests
}

// MTLSEndpoint returns the base URL for the mTLS API (separate port from the dashboard).
// When MTLSHost is set (written by "enroll" from the server's enrollment response), it
// is used as the hostname so agents bypass Cloudflare and hit the server directly.
// Falls back to deriving the host from CertForgeURL for backward compatibility.
func (c *Config) MTLSEndpoint() string {
	port := c.MTLSPort
	if port == 0 {
		port = 8443
	}
	// Prefer the direct-DNS mTLS host returned at enrollment time.
	if c.MTLSHost != "" {
		return fmt.Sprintf("https://%s:%d", c.MTLSHost, port)
	}
	// Legacy fallback: derive host from CertForgeURL.
	// e.g. https://app.certgovernance.app → https://app.certgovernance.app:8443
	// The URL may carry a port, a path or a trailing slash ("https://host/");
	// only its host is kept.
	base := strings.TrimSpace(c.CertForgeURL)
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
		return "https://" + net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	}
	return fmt.Sprintf("%s:%d", strings.TrimRight(c.CertForgeURL, "/"), port)
}

// DefaultPath returns the default config file path.
func DefaultPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".certforge-discovery", "config.yaml")
}

// Load reads and parses a config file, expanding environment variables.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	data = []byte(os.ExpandEnv(string(data)))

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	// "https://app.example/" would otherwise build "https://app.example//api/v1/..." URLs
	// with a double slash.
	cfg.CertForgeURL = strings.TrimRight(strings.TrimSpace(cfg.CertForgeURL), "/")
	if cfg.CertForgeURL == "" {
		return nil, fmt.Errorf("certforge_url is required")
	}
	if cfg.APIKey == "" && cfg.ClientCertFile == "" {
		return nil, fmt.Errorf("api_key or mTLS client_cert is required")
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 6 * time.Hour
	}
	return &cfg, nil
}

// Save writes cfg to path, creating the directory if needed.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
