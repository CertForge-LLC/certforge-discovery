package scan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ct "github.com/certforge-llc/certforge-discovery/cachain/chaintest"
)

// The chain reaches the wire format from an endpoint, a file and a secret.
func TestChainReported(t *testing.T) {
	root := ct.CA(t, "Root 384", ct.Key(t, "p384"), nil)
	ct.Trust(t, root)
	inter := ct.CA(t, "Int 256", ct.Key(t, "p256"), root)
	leaf := ct.Leaf(t, "chain.test", "p256", inter, 30)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{
		{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: leaf.Key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())

	path := filepath.Join(t.TempDir(), "full.pem")
	if err := os.WriteFile(path, []byte(ct.PEM(leaf, inter)), 0o600); err != nil {
		t.Fatal(err)
	}
	for source, certs := range map[string]any{
		"served": probeTLS(context.Background(), host, port, nil, PQCOptions{}, nil),
		"file":   parseLocalCerts(path, nil),
	} {
		b, _ := json.Marshal(certs)
		for _, want := range []string{`"ca_chain":{"cas":[{"name":"Int 256","alg":"ec","bits":256`, `"trust":"public","source":"` + source + `"`} {
			if strings.Count(string(b), want) != 1 {
				t.Errorf("%s: %s lacks %s", source, b, want)
			}
		}
	}
	if k := parseK8sCert([]byte(ct.PEM(leaf)), "ns/tls", nil); len(k) != 1 || k[0].Chain == nil || k[0].Chain.Source != "signature" {
		t.Errorf("secret with only the leaf: %+v", k)
	}
}
