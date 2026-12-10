package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/client"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc.test"},
		DNSNames:     []string{"pqc.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startTLS runs a TLS server on loopback and returns its port.
func startTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	cfg.Certificates = []tls.Certificate{testCert(t)}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

const pqcTestTimeout = 2 * time.Second

func handshakeState(t *testing.T, addr string) tls.ConnectionState {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState()
}

func scanOne(t *testing.T, port string, opts PQCOptions) *client.PQCInfo {
	t.Helper()
	certs := probeTLS(context.Background(), "127.0.0.1", port, nil, opts, nil)
	if len(certs) != 1 {
		t.Fatalf("got %d certs, want 1", len(certs))
	}
	if certs[0].PQC == nil {
		t.Fatal("no PQC info")
	}
	return certs[0].PQC
}

func TestPQCActive(t *testing.T) {
	port := startTLS(t, &tls.Config{}) // Go defaults include X25519MLKEM768
	info := scanOne(t, port, PQCOptions{Enabled: true, MLDSA: true})
	if info.Readiness != client.PQCActive {
		t.Errorf("readiness = %q, want %q", info.Readiness, client.PQCActive)
	}
	if info.TLSVersion != "1.3" || info.KeyExchange != "X25519MLKEM768" {
		t.Errorf("version/kex = %q/%q", info.TLSVersion, info.KeyExchange)
	}
	if len(info.HybridGroups) != 3 {
		t.Errorf("hybrid groups = %v, want all 3", info.HybridGroups)
	}
	if info.MLDSA != "rejected" {
		t.Errorf("ml_dsa = %q, want rejected (server has an ECDSA cert)", info.MLDSA)
	}
}

func TestPQCServerPrefersClassicalStillActive(t *testing.T) {
	// Server lists X25519 first but supports the hybrid when that's all a client offers.
	port := startTLS(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}})
	info := scanOne(t, port, PQCOptions{Enabled: true})
	if info.Readiness != client.PQCActive {
		t.Errorf("readiness = %q, want %q", info.Readiness, client.PQCActive)
	}
	if len(info.HybridGroups) != 1 || info.HybridGroups[0] != "X25519MLKEM768" {
		t.Errorf("hybrid groups = %v", info.HybridGroups)
	}
}

func TestPQCTLS13NoMLKEM(t *testing.T) {
	port := startTLS(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	info := scanOne(t, port, PQCOptions{Enabled: true})
	if len(info.HybridGroups) != 0 {
		t.Errorf("hybrid groups = %v, want none", info.HybridGroups)
	}
	// 127.0.0.1 is the agent's own host, but no libs were passed.
	if info.Readiness != client.PQCTLS13NoPQC {
		t.Errorf("readiness = %q, want %q", info.Readiness, client.PQCTLS13NoPQC)
	}

	// Same endpoint, with host libraries known: ML-KEM-capable lib → config change.
	libs := []client.CryptoLib{{Name: "openssl", Version: "3.5.1", MLKEM: true}}
	info = scanOne(t, port, PQCOptions{Enabled: true, HostLibs: libs})
	if info.Readiness != client.PQCConfigChange {
		t.Errorf("readiness = %q, want %q", info.Readiness, client.PQCConfigChange)
	}
	libs = []client.CryptoLib{{Name: "openssl", Version: "3.0.13", MLKEM: false}}
	info = scanOne(t, port, PQCOptions{Enabled: true, HostLibs: libs})
	if info.Readiness != client.PQCUpgradeNeeded {
		t.Errorf("readiness = %q, want %q", info.Readiness, client.PQCUpgradeNeeded)
	}
}

func TestPQCLegacy(t *testing.T) {
	port := startTLS(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	libs := []client.CryptoLib{{Name: "openssl", Version: "3.5.1", MLKEM: true}}
	info := scanOne(t, port, PQCOptions{Enabled: true, MLDSA: true, HostLibs: libs})
	if info.Readiness != client.PQCLegacy || info.TLSVersion != "1.2" {
		t.Errorf("readiness/version = %q/%q, want legacy/1.2", info.Readiness, info.TLSVersion)
	}
	if info.MLDSA != "" {
		t.Errorf("ml_dsa = %q, want not probed on TLS 1.2", info.MLDSA)
	}
}

func TestPQCDisabled(t *testing.T) {
	port := startTLS(t, &tls.Config{})
	certs := probeTLS(context.Background(), "127.0.0.1", port, nil, PQCOptions{}, nil)
	if len(certs) != 1 || certs[0].PQC != nil {
		t.Fatalf("want 1 cert without PQC info, got %+v", certs)
	}
}

func TestSigSchemeProbeAcceptsSupported(t *testing.T) {
	port := startTLS(t, &tls.Config{})
	ok, err := probeSigSchemes(context.Background(), "127.0.0.1:"+port, "pqc.test",
		[]uint16{uint16(tls.ECDSAWithP256AndSHA256)}, 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("ECDSA offer: ok=%v err=%v, want ServerHello", ok, err)
	}
}

func TestOpenSSLHasMLKEM(t *testing.T) {
	for v, want := range map[string]bool{
		"1.1.1w": false, "3.0.13": false, "3.4.1": false, "3.5.0": true, "3.6.0": true, "4.0.0": true,
	} {
		if got := opensslHasMLKEM(v); got != want {
			t.Errorf("opensslHasMLKEM(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestDetectCryptoLibs(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pad := make([]byte, 3<<20) // push markers across chunk boundaries
	old := write("libcrypto.so.3", append(append([]byte{}, pad...), []byte("\x00OpenSSL 3.0.13 30 Jan 2024\x00")...))
	newer := write("libcrypto-new.so.3", []byte("\x00OpenSSL 3.5.1 1 Jul 2025\x00"))
	boring := write("envoy", append([]byte("\x00OpenSSL 1.1.1 (compatible; BoringSSL)\x00"), append(pad[:1<<20-5], []byte("X25519MLKEM768")...)...))
	none := write("other", []byte("nothing here"))
	link := filepath.Join(dir, "libcrypto.so")
	if err := os.Symlink(newer, link); err != nil {
		t.Fatal(err)
	}

	libs := detectCryptoLibsIn([]string{old, newer, link, boring, none, filepath.Join(dir, "missing")})
	want := []client.CryptoLib{
		{Name: "openssl", Version: "3.0.13", Path: old, MLKEM: false},
		{Name: "openssl", Version: "3.5.1", Path: newer, MLKEM: true},
		{Name: "boringssl", Path: boring, MLKEM: true},
	}
	if len(libs) != len(want) {
		t.Fatalf("got %+v, want %+v", libs, want)
	}
	for i := range want {
		if libs[i] != want[i] {
			t.Errorf("lib %d = %+v, want %+v", i, libs[i], want[i])
		}
	}
}

func TestReadinessLocalLibsOnly(t *testing.T) {
	info := &client.PQCInfo{CryptoLibs: []client.CryptoLib{{Name: "openssl", Version: "3.0.2"}}}
	if got := Readiness(info); got != client.PQCUpgradeNeeded {
		t.Errorf("got %q, want %q", got, client.PQCUpgradeNeeded)
	}
	if got := Readiness(&client.PQCInfo{}); got != client.PQCUnknown {
		t.Errorf("got %q, want unknown", got)
	}
}
