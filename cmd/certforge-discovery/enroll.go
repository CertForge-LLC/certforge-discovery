package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/config"
)

// cmdEnroll exchanges a one-time enrollment token for an mTLS client certificate.
// Usage: certforge-discovery enroll [-token <otp>] [-url <certforge-url>] [-ca <file>] [-config <path>] [-label <name>]
func cmdEnroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	token := fs.String("token", "", "one-time enrollment token. Leave it out to be asked for it, or set "+envEnrollToken)
	caFile := fs.String("ca", "", "PEM file with the CA that signed the server's certificate, for a self-hosted server with a private CA")
	certforgeURL := fs.String("url", defaultBaseURL, "CertForge URL (dashboard port, e.g. https://app.certgov.app)")
	mtlsPort := fs.Int("mtls-port", 8443, "CertForge mTLS port (used after enrollment, not for the enroll call itself)")
	cfgPath := fs.String("config", config.DefaultPath(), "config file path to update after enrollment")
	label := fs.String("label", "discovery", "label for this agent in CertForge")
	_ = fs.Parse(args)

	otp, err := enrollmentToken(*token, os.Getenv(envEnrollToken), os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// Storage directory alongside the config file.
	storageDir := filepath.Dir(*cfgPath)
	if err := os.MkdirAll(storageDir, 0700); err != nil {
		log.Fatalf("create storage dir: %v", err)
	}

	certPath := filepath.Join(storageDir, "client.crt")
	keyPath := filepath.Join(storageDir, "client.key")
	caPath := filepath.Join(storageDir, "certforge-ca.crt")

	// 1. Generate a fresh ECDSA P-384 key pair.
	fmt.Println("Generating ECDSA P-384 key pair...")
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}

	// 2. Build a CSR.
	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: fmt.Sprintf("discovery:%s", *label),
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, privateKey)
	if err != nil {
		log.Fatalf("create CSR: %v", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	// 3. Send the CSR to the regular HTTPS port. The mTLS port needs the client
	// certificate this call returns.
	fmt.Printf("Enrolling with CertForge at %s...\n", *certforgeURL)
	result, err := requestEnrollment(*certforgeURL, *caFile, enrollRequest{Token: otp, CSRPEM: csrPEM, Label: *label})
	if err != nil {
		log.Fatalf("enroll: %v", err)
	}

	// 4. Persist key, cert, and CA cert.
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		log.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		log.Fatalf("write client key: %v", err)
	}
	if err := os.WriteFile(certPath, []byte(result.CertPEM), 0600); err != nil {
		log.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(caPath, []byte(result.CAPEM), 0600); err != nil {
		log.Fatalf("write CA cert: %v", err)
	}
	// Save the mTLS server's TLS cert for pinning. The agent uses this to verify
	// the server on port 8443 instead of the system trust store.
	serverCertPath := filepath.Join(storageDir, "certforge-server.crt")
	if result.MTLSServerCert != "" {
		if err := os.WriteFile(serverCertPath, []byte(result.MTLSServerCert), 0600); err != nil {
			log.Fatalf("write server cert: %v", err)
		}
	}

	// Parse and show cert details.
	var cert *x509.Certificate
	if block, _ := pem.Decode([]byte(result.CertPEM)); block != nil {
		cert, _ = x509.ParseCertificate(block.Bytes)
	}

	fmt.Println("\n✅ Enrollment successful!")
	fmt.Printf("   Client cert:   %s\n", certPath)
	fmt.Printf("   Client key:    %s\n", keyPath)
	fmt.Printf("   CA cert:       %s\n", caPath)
	if result.MTLSServerCert != "" {
		fmt.Printf("   Server cert:   %s  (pinned for mTLS verification)\n", serverCertPath)
	}
	if cert != nil {
		fmt.Printf("   Valid until:   %s\n", cert.NotAfter.Format("2006-01-02"))
		fmt.Printf("   CN:            %s\n", cert.Subject.CommonName)
	}
	if result.MTLSEndpoint != "" {
		fmt.Printf("   mTLS endpoint: %s\n", result.MTLSEndpoint)
	}

	// 5. Update the config file if it exists.
	cfg, loadErr := config.Load(*cfgPath)
	if loadErr != nil {
		// Config doesn't exist yet — create a minimal one.
		cfg = &config.Config{}
	}
	// Always update the URL and mTLS port from the flags so the agent talks to the
	// same server the enrollment was performed against — not a stale URL from a
	// previous setup or a different region.
	cfg.CertForgeURL = *certforgeURL
	cfg.MTLSPort = *mtlsPort
	cfg.ClientCertFile = certPath
	cfg.ClientKeyFile = keyPath
	// MTLSHost: the server returns a direct-DNS hostname that bypasses Cloudflare
	// (e.g. usagent.certgov.app). Parse it from the host:port endpoint string.
	// If the server didn't return one, clear any previous value so the fallback
	// (derive from CertForgeURL) is used.
	if result.MTLSEndpoint != "" {
		host := result.MTLSEndpoint
		// Parse both host and port from the server's returned endpoint (e.g. "usagent.certgov.app:8444").
		// The server knows its own mTLS port; use it instead of the -mtls-port flag default.
		if i := strings.LastIndex(host, ":"); i > strings.LastIndex(host, "]") {
			portStr := host[i+1:]
			host = host[:i]
			if p, convErr := strconv.Atoi(portStr); convErr == nil && p > 0 {
				cfg.MTLSPort = p
			}
		}
		cfg.MTLSHost = host
	} else {
		cfg.MTLSHost = ""
	}
	// Pin the mTLS server's TLS cert: the server always uses a self-signed cert on
	// port 8443, so we save it and point server_ca at it. The mTLS client uses this
	// instead of the system trust store for server verification.
	if result.MTLSServerCert != "" {
		cfg.ServerCAFile = serverCertPath
	} else {
		cfg.ServerCAFile = "" // fallback: system trust (older server)
	}
	cfg.APIKey = "" // cleared — mTLS client cert is the credential from this point on
	if err := config.Save(*cfgPath, cfg); err != nil {
		fmt.Printf("   Warning: could not update config: %v\n", err)
		fmt.Println("   Add these lines to your config manually:")
		fmt.Printf("     client_cert: %s\n", certPath)
		fmt.Printf("     client_key:  %s\n", keyPath)
		fmt.Printf("     server_ca:   %s\n", caPath)
	} else {
		fmt.Printf("   Config updated: %s\n", *cfgPath)
	}
	fmt.Println("\nThe agent will now use mTLS for all CertForge communication.")
	fmt.Println("Your api_key is no longer required and can be removed from the config.")
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Println("  Run a one-off scan:")
	fmt.Println("    certforge-discovery scan -domain example.com")
	fmt.Println()
	fmt.Println("  Or start the agent (polls on your configured interval):")
	fmt.Println("    certforge-discovery agent")
}

// envEnrollToken holds the token for scripted installs. Other users of the
// computer can read a command line, but not the environment.
const envEnrollToken = "CERTGOV_ENROLL_TOKEN"

// enrollmentToken takes the token from -token, the environment, or a line on
// stdin, in that order.
func enrollmentToken(flagValue, env string, in io.Reader) (string, error) {
	for _, t := range []string{flagValue, env} {
		if t = strings.TrimSpace(t); t != "" {
			return t, nil
		}
	}
	fmt.Fprint(os.Stderr, "Enrollment token: ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	if line = strings.TrimSpace(line); line == "" {
		return "", errors.New("no enrollment token: create one in CertForge under Integrations > Connector Agents > Enroll Agent")
	}
	return line, nil
}

type enrollRequest struct {
	Token  string `json:"token"`
	CSRPEM string `json:"csr_pem"`
	Label  string `json:"label"`
}

type enrollResponse struct {
	CertPEM        string `json:"cert_pem"`
	CAPEM          string `json:"ca_pem"`
	MTLSEndpoint   string `json:"mtls_endpoint"`    // host:port for mTLS (e.g. usagent.certgov.app:8443)
	MTLSServerCert string `json:"mtls_server_cert"` // mTLS server TLS cert PEM, pinned for server verification
}

// requestEnrollment exchanges the token and CSR for a client certificate. The
// answer says which server certificate to trust from then on, so the server
// has to prove who it is here. caFile adds a private CA to the system's.
func requestEnrollment(baseURL, caFile string, req enrollRequest) (*enrollResponse, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%q is not a server address. Use one like https://app.certgov.app", baseURL)
	}
	if h := u.Hostname(); u.Scheme != "https" && !(u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")) {
		return nil, fmt.Errorf("%s is not an https address. Enrollment needs https", baseURL)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read the CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("%s has no PEM certificate", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	hc := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		// The token is for the server that was named, not one it points to.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Post(u.String()+"/v1/agent/enroll", "application/json", bytes.NewReader(payload))
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, fmt.Errorf("the server's certificate could not be verified (%w). If your server uses a private CA, pass its certificate with -ca <file>", certErr.Err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read the server's answer: %w", err)
	}
	if loc := resp.Header.Get("Location"); resp.StatusCode/100 == 3 && loc != "" {
		return nil, fmt.Errorf("the server redirects to %s. Use that server's address with -url", loc)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	var out enrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("the server's answer can't be read: %w", err)
	}
	if out.CertPEM == "" || out.CAPEM == "" {
		return nil, errors.New("the server's answer has no certificate")
	}
	return &out, nil
}

func buildMTLSURL(baseURL string, port int) string {
	// Strip existing port if present, add mTLS port.
	for _, pfx := range []string{"https://", "http://"} {
		if len(baseURL) > len(pfx) && baseURL[:len(pfx)] == pfx {
			host := baseURL[len(pfx):]
			// Remove any existing port.
			for i := len(host) - 1; i >= 0; i-- {
				if host[i] == ':' {
					host = host[:i]
					break
				}
			}
			return fmt.Sprintf("https://%s:%d", host, port)
		}
	}
	return fmt.Sprintf("https://%s:%d", baseURL, port)
}
