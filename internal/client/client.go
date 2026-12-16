package client

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/certforge-llc/certforge-discovery/cachain"
	"github.com/certforge-llc/certforge-discovery/fingerprint"
)

// Client talks to the CertForge discovery API.
// It supports two auth modes:
//   - Bearer token (legacy): set apiKey; uses the dashboard endpoint (dashURL).
//   - mTLS (preferred): set clientCert + serverCA; uses the mTLS endpoint (mtlsURL).
//     When mTLS is active, apiKey is ignored and requests go to the mTLS port.
type Client struct {
	dashURL      string // dashboard base URL (bearer token path)
	mtlsURL      string // mTLS server base URL (e.g. https://host:8443)
	apiKey       string // bearer token (empty when using mTLS)
	version      string // binary version reported via X-Agent-Version header
	pollInterval string // poll interval reported via X-Poll-Interval header (seconds)
	http         *http.Client
	useMTLS      bool
}

// SetPollInterval records the agent's configured poll interval (in seconds) so it is
// reported to CertForge via X-Poll-Interval on every request. 0 means "unset / don't report".
func (c *Client) SetPollInterval(seconds int) {
	if seconds > 0 {
		c.pollInterval = strconv.Itoa(seconds)
	}
}

// New returns a bearer-token client (legacy mode).
func New(baseURL, apiKey, version string) *Client {
	return &Client{
		dashURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		version: version,
		http:    &http.Client{Timeout: 30 * time.Second},
		useMTLS: false,
	}
}

// NewMTLS returns a client that authenticates with a client certificate.
// certFile and keyFile are paths to the PEM client cert and key written by the enroll command.
// caFile is the path to the CertForge client CA PEM (for server cert pinning on the mTLS port).
// dashURL is the dashboard base URL (for endpoints not yet on the mTLS server).
// mtlsURL is the base URL of the mTLS server (e.g. https://host:8443).
func NewMTLS(dashURL, mtlsURL, certFile, keyFile, caFile, version string) (*Client, error) {
	clientCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		MinVersion:   tls.VersionTLS12,
		// RootCAs is set only when a custom server CA is provided (self-hosted deployments
		// with a self-signed mTLS server cert). When empty, the system trust store is used
		// — this is the right default for SaaS deployments where the mTLS server presents
		// an ACME/Let's Encrypt cert that is already trusted by the OS.
	}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read server CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("server CA: no valid certs in %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}

	transport := &http.Transport{TLSClientConfig: tlsCfg}
	return &Client{
		dashURL: strings.TrimRight(dashURL, "/"),
		mtlsURL: strings.TrimRight(mtlsURL, "/"),
		version: version,
		http:    &http.Client{Timeout: 30 * time.Second, Transport: transport},
		useMTLS: true,
	}, nil
}

// baseURL returns the appropriate base URL for the given path.
// Discovery API paths (/api/v1/discovery/...) go to the mTLS endpoint when active.
func (c *Client) baseURL(path string) string {
	if c.useMTLS && c.mtlsURL != "" {
		return c.mtlsURL
	}
	return c.dashURL
}

// Region is one entry from GET /api/v1/regions.
type Region struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	ComingSoon bool   `json:"coming_soon"`
}

// ListRegions fetches available CertForge regions. No auth required.
func ListRegions(baseURL string) ([]Region, error) {
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Get(baseURL + "/api/v1/regions")
	if err != nil {
		return nil, fmt.Errorf("fetch regions: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("regions: %s %s", resp.Status, b)
	}
	var out struct {
		Regions []Region `json:"regions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode regions: %w", err)
	}
	return out.Regions, nil
}

// ScanConfig is the work list returned by GET /api/v1/discovery/config.
type ScanConfig struct {
	Domains []DomainConfig `json:"domains"`
	Targets []TargetConfig `json:"targets"`

	// HTTPProbe is the organization's switch for the HTTP probe used to
	// identify devices. nil from servers that don't have the setting.
	HTTPProbe *bool `json:"http_probe"`
}

type DomainConfig struct {
	Domain    string `json:"domain"`
	ScanLocal bool   `json:"scan_local"`
}

type TargetConfig struct {
	Target string `json:"target"`
	Ports  string `json:"ports"`
}

// GetConfig fetches the scan work list for this org.
func (c *Client) GetConfig() (*ScanConfig, error) {
	var cfg ScanConfig
	if err := c.get("/api/v1/discovery/config", &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Cert is one discovered certificate sent to the ingest endpoint.
type Cert struct {
	Fingerprint  string     `json:"fingerprint"`
	Serial       string     `json:"serial"`
	Issuer       string     `json:"issuer"`
	Subject      string     `json:"subject"`
	SANs         string     `json:"sans"`
	Domain       string     `json:"domain"`
	NotBefore    *time.Time `json:"not_before"`
	NotAfter     *time.Time `json:"not_after"`
	Source       string     `json:"source"`        // ct_log | tls_scan | local | k8s
	SourceDetail string     `json:"source_detail"` // e.g. "10.0.0.1:443" or "default/my-tls-secret"
	SeenDeployed bool       `json:"seen_deployed"`
	ScanHosts    string     `json:"scan_hosts"`
	EKU          []string   `json:"eku"`
	IssuerType   string     `json:"issuer_type,omitempty"`   // "internal_ca" when signed by a known internal CA
	KeyAlgorithm string     `json:"key_algorithm,omitempty"` // "rsa" | "ec" | "ed25519" | "ml-dsa-65" | ...
	KeyBits      int        `json:"key_bits,omitempty"`      // e.g. 2048, 4096, 256, 384

	// SignatureAlgorithm is what the issuer signed this cert with, e.g.
	// "SHA256-RSA", "ECDSA-SHA384" or "ML-DSA-65".
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	// PQCCert is the post-quantum readiness of the certificate itself:
	// PQCCertSigned or PQCCertReissue. It is independent of key exchange.
	PQCCert string `json:"pqc_cert,omitempty"`

	PQC *PQCInfo `json:"pqc,omitempty"` // post-quantum readiness of the endpoint/host serving this cert

	// Device is what serves this cert (tls_scan only).
	Device *fingerprint.Device `json:"device,omitempty"`

	// Chain is the CAs above this cert and their keys.
	Chain *cachain.Chain `json:"ca_chain,omitempty"`
}

// Post-quantum readiness has two separate signals:
//
//   - Key exchange (PQCInfo.KeyExchangeReadiness, also PQCInfo.Readiness):
//     whether the server negotiates a hybrid ML-KEM key exchange. Fixing it is
//     a server or TLS library change; the certificate stays the same.
//   - Certificate signature (Cert.PQCCert, PQCInfo.CertReadiness): whether the
//     certificate uses ML-DSA, SLH-DSA or a composite ML-DSA signature. Fixing
//     it needs a re-issue from a CA that can sign with one.
//
// Key exchange levels, from best to worst.
const (
	PQCActive        = "pqc_active"     // endpoint negotiates a hybrid ML-KEM key exchange today
	PQCConfigChange  = "config_change"  // TLS 1.3 and the TLS library has ML-KEM: enable it in config
	PQCUpgradeNeeded = "upgrade_needed" // TLS 1.3, but the TLS library has no ML-KEM: upgrade it first
	PQCTLS13NoPQC    = "tls13_no_pqc"   // TLS 1.3 without ML-KEM; library unknown (remote endpoint)
	PQCLegacy        = "legacy"         // no TLS 1.3: ML-KEM is impossible until TLS 1.3 is on
	PQCUnknown       = "unknown"
)

// Certificate signature levels.
const (
	PQCCertSigned  = "pqc_signed"     // key and issuer signature are ML-DSA, SLH-DSA or composite ML-DSA
	PQCCertReissue = "reissue_needed" // classical (RSA/ECDSA/EdDSA): re-issue from a PQC-capable CA
)

// PQCInfo describes how ready an endpoint (tls_scan) or host (local) is for
// post-quantum TLS.
type PQCInfo struct {
	Readiness string `json:"readiness"` // key exchange level; kept for older CertGov servers, same as KeyExchangeReadiness

	KeyExchangeReadiness string `json:"key_exchange_readiness,omitempty"` // PQCActive ... PQCLegacy, PQCUnknown
	// CertReadiness is the certificate signature level of the endpoint:
	// PQCCertSigned when the served cert is post-quantum or the endpoint also
	// serves an ML-DSA cert to clients that ask for one (MLDSA "accepted").
	CertReadiness string `json:"cert_readiness,omitempty"`
	CertSignature string `json:"cert_signature,omitempty"` // signature algorithm of the served leaf cert

	TLSVersion   string      `json:"tls_version,omitempty"`   // highest version the endpoint negotiated: "1.3", "1.2", ...
	KeyExchange  string      `json:"key_exchange,omitempty"`  // group picked when offered a modern client's list (hybrid first)
	HybridGroups []string    `json:"hybrid_groups,omitempty"` // PQ hybrid groups the endpoint accepted when offered alone
	MLDSA        string      `json:"ml_dsa,omitempty"`        // accepted | rejected | inconclusive (only when probed)
	CryptoLibs   []CryptoLib `json:"crypto_libs,omitempty"`   // TLS libraries found on the agent host (local / same-host endpoints)
}

// CryptoLib is a TLS library (shared or statically linked) found on the agent host.
type CryptoLib struct {
	Name    string `json:"name"`              // openssl | boringssl | libressl
	Version string `json:"version,omitempty"` // e.g. "3.5.1"; BoringSSL has no versions
	Path    string `json:"path"`
	MLKEM   bool   `json:"ml_kem"` // library implements ML-KEM key exchange
}

// IngestResult is the response from POST /api/v1/discovery/ingest.
type IngestResult struct {
	Ingested int `json:"ingested"`
	Errors   int `json:"errors"`
}

// Ingest posts a batch of discovered certs to CertForge.
func (c *Client) Ingest(certs []Cert) (*IngestResult, error) {
	body, err := json.Marshal(map[string]any{"certs": certs})
	if err != nil {
		return nil, err
	}
	var result IngestResult
	if err := c.post("/api/v1/discovery/ingest", body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// StatsResult is the response from GET /api/v1/discovery/stats.
type StatsResult struct {
	DiscoveredCerts int    `json:"discovered_certs"`
	OrgID           string `json:"org_id"`
}

// GetStats returns the count of discovered certs stored for this org.
func (c *Client) GetStats() (*StatsResult, error) {
	var r StatsResult
	if err := c.get("/api/v1/discovery/stats", &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ClearCerts deletes all discovered certs stored for this org on CertForge.
func (c *Client) ClearCerts() error {
	return c.delete("/api/v1/discovery/certs")
}

// MarkDomainScanned reports scan completion for a domain so CertForge UI timestamps update.
func (c *Client) MarkDomainScanned(domain, status, scanErr string) error {
	body, _ := json.Marshal(map[string]string{
		"domain": domain,
		"status": status,
		"error":  scanErr,
	})
	return c.post("/api/v1/discovery/domains/scanned", body, nil)
}

func (c *Client) addAuth(req *http.Request) {
	if !c.useMTLS && c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	// mTLS: auth is the client cert presented at TLS layer — no header needed.
	if c.version != "" {
		req.Header.Set("X-Agent-Version", c.version)
	}
	if c.pollInterval != "" {
		req.Header.Set("X-Poll-Interval", c.pollInterval)
	}
}

func (c *Client) delete(path string) error {
	req, err := http.NewRequest(http.MethodDelete, c.baseURL(path)+path, nil)
	if err != nil {
		return err
	}
	c.addAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("DELETE %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("DELETE %s: %s %s", path, resp.Status, b)
	}
	return nil
}

func (c *Client) get(path string, out any) error {
	req, err := http.NewRequest(http.MethodGet, c.baseURL(path)+path, nil)
	if err != nil {
		return err
	}
	c.addAuth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET %s: %s %s", path, resp.Status, b)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) post(path string, body []byte, out any) error {
	req, err := http.NewRequest(http.MethodPost, c.baseURL(path)+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.addAuth(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("POST %s: %s %s", path, resp.Status, b)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// LiveCheckWork is a live check CertGov queued for this agent: hostnames to
// TLS-check. Ports overrides the agent's default port list when set. RunID is
// empty when there is nothing to do.
type LiveCheckWork struct {
	RunID     string   `json:"run_id"`
	Hosts     []string `json:"hosts"`
	Ports     []string `json:"ports,omitempty"`
	HTTPProbe *bool    `json:"http_probe"` // see ScanConfig
}

// LiveHostResult is what one hostname served.
type LiveHostResult struct {
	Host      string     `json:"host"`
	Status    string     `json:"status"` // serving | unreachable
	Serial    string     `json:"served_serial,omitempty"`
	FP        string     `json:"served_fp,omitempty"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	Issuer    string     `json:"issuer,omitempty"`
	Addr      string     `json:"addr,omitempty"`
	Error     string     `json:"error,omitempty"`

	PQC    *PQCInfo            `json:"pqc,omitempty"`
	Device *fingerprint.Device `json:"device,omitempty"`
	Chain  *cachain.Chain      `json:"ca_chain,omitempty"`

	// OtherPorts lists the host's other ports that served a certificate; the
	// fields above describe the first port that did (443 when it does).
	OtherPorts []LiveHostResult `json:"other_ports,omitempty"`
}

// ClaimLiveCheck asks CertGov for a live check queued for this agent.
func (c *Client) ClaimLiveCheck() (*LiveCheckWork, error) {
	var w LiveCheckWork
	if err := c.get("/api/v1/discovery/live-check", &w); err != nil {
		return nil, err
	}
	return &w, nil
}

// PostLiveCheck sends a batch of host results. done=true closes the run.
func (c *Client) PostLiveCheck(runID string, results []LiveHostResult, done bool) error {
	body, err := json.Marshal(map[string]any{"run_id": runID, "results": results, "done": done})
	if err != nil {
		return err
	}
	return c.post("/api/v1/discovery/live-check", body, nil)
}
