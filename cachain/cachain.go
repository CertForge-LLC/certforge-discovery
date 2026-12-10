// Package cachain reads which CAs are above a certificate and what keys they
// use. The agent and CertGov share it, so both judge a chain the same way.
package cachain

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// Trust says whether a chain leads to a publicly trusted root.
const (
	TrustPublic  = "public"
	TrustPrivate = "private"
	TrustUnknown = ""
)

// CAKey is one CA certificate in a leaf's chain and the key it signs with.
type CAKey struct {
	Name string `json:"name"`           // subject CN (or O) of the CA certificate
	Alg  string `json:"alg"`            // "ec" | "rsa" | "ed25519" | "" (not known)
	Bits int    `json:"bits,omitempty"` // 0 = not known (an RSA issuer we only saw a signature from)
	FP   string `json:"fp,omitempty"`   // sha256 of the DER, when the certificate itself was seen
	Root bool   `json:"root,omitempty"` // self-signed
	// Inferred is true when the CA certificate was not seen: its key was read
	// off the signature it made. See signerKey.
	Inferred bool `json:"inferred,omitempty"`
}

// Label names the key: "ECDSA P-256", "RSA 2048", "RSA".
func (k CAKey) Label() string { return KeyLabel(k.Alg, k.Bits) }

// Token is the key in the spelling rules use: "ecdsa-p256", "rsa-2048", "rsa".
func (k CAKey) Token() string {
	switch {
	case k.Alg == "ec" && k.Bits > 0:
		return fmt.Sprintf("ecdsa-p%d", k.Bits)
	case k.Alg == "rsa" && k.Bits > 0:
		return fmt.Sprintf("rsa-%d", k.Bits)
	}
	return k.Alg
}

// KeyLabel is the display name of a key algorithm and size.
func KeyLabel(alg string, bits int) string {
	switch alg {
	case "ec":
		if bits == 0 {
			return "ECDSA"
		}
		return fmt.Sprintf("ECDSA P-%d", bits)
	case "rsa":
		if bits == 0 {
			return "RSA"
		}
		return fmt.Sprintf("RSA %d", bits)
	case "ed25519":
		return "Ed25519"
	case "":
		return "Unknown"
	}
	return strings.ToUpper(alg)
}

// Chain is what is known about the CAs above a leaf certificate.
type Chain struct {
	CAs   []CAKey `json:"cas"`
	Trust string  `json:"trust,omitempty"`
	// Source: "served" (the endpoint sent it), "file" (a certificate file or
	// Kubernetes secret), "issued" (CertGov has the PEM), "signature" (only the
	// leaf was available), "issuer" (only the issuer's name was, and CertGov's
	// CA catalog knows it).
	Source    string    `json:"source,omitempty"`
	CheckedAt time.Time `json:"checked_at"`

	LeafAlg  string `json:"leaf_alg,omitempty"` // set for certificates CertGov issued
	LeafBits int    `json:"leaf_bits,omitempty"`
}

// Tokens lists the distinct CA key tokens of the chain.
func (c Chain) Tokens() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, k := range c.CAs {
		if t := k.Token(); t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// P256 returns the first CA in the chain with an ECDSA P-256 key, or nil.
func (c Chain) P256() *CAKey {
	for i, k := range c.CAs {
		if k.Alg == "ec" && k.Bits == 256 {
			return &c.CAs[i]
		}
	}
	return nil
}

// PublicKeyInfo returns the algorithm ("rsa", "ec", "ed25519") and size of a
// certificate's key.
func PublicKeyInfo(pub any) (string, int) {
	switch p := pub.(type) {
	case *rsa.PublicKey:
		return "rsa", p.N.BitLen()
	case *ecdsa.PublicKey:
		return "ec", p.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "ed25519", 256
	}
	return "", 0
}

// signerKey reads a CA's key type off a signature it made. The Baseline
// Requirements (7.1.3.2.2) tie the ECDSA hash to the signing curve: P-256 signs
// with SHA-256, P-384 with SHA-384, P-521 with SHA-512. So for a publicly
// trusted certificate the signature alone names the issuer's curve. A private
// CA may mix them, which is why the result is only used for public chains.
func signerKey(c *x509.Certificate) (alg string, bits int) {
	switch c.SignatureAlgorithm {
	case x509.ECDSAWithSHA256:
		return "ec", 256
	case x509.ECDSAWithSHA384:
		return "ec", 384
	case x509.ECDSAWithSHA512:
		return "ec", 521
	case x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return "rsa", 0
	case x509.PureEd25519:
		return "ed25519", 256
	}
	return "", 0
}

func caName(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if len(n.Organization) > 0 {
		return n.Organization[0]
	}
	return "Unnamed CA"
}

// Roots returns the public roots used to decide whether a chain is publicly
// trusted: Mozilla's list, compiled in. The machine's own trust store is not
// used, because companies add their private roots to it. Tests replace it.
var Roots = sync.OnceValue(func() *x509.CertPool {
	pool := x509.NewCertPool()
	for r := range bundle.Roots() {
		if c, err := x509.ParseCertificate(r.Certificate); err == nil {
			pool.AddCert(c)
		}
	}
	return pool
})

// FromCerts reads the CA keys above certs[0], the leaf. certs is what a server
// sent or a CA returned, leaf first.
//
// When the leaf verifies against the public roots, the CAs are those of the best
// path to a root: one without a P-256 CA if there is one, else the shortest.
// Servers often send a cross-certificate that leads to a second, older root; a
// browser that rejects that path uses the other one, so it must not count.
//
// Otherwise the CAs are whatever the sent certificates link up to, and the last
// one's signature tells us the key of the issuer that was not sent.
func FromCerts(certs []*x509.Certificate, source string) Chain {
	return fromCerts(certs, source, false)
}

// FromCTLeaf reads what a certificate from a CT log says about its issuer.
// Only publicly trusted CAs log their certificates.
func FromCTLeaf(leaf *x509.Certificate) Chain {
	return fromCerts([]*x509.Certificate{leaf}, "signature", true)
}

func fromCerts(certs []*x509.Certificate, source string, public bool) Chain {
	ch := Chain{Source: source, CheckedAt: time.Now().UTC(), CAs: []CAKey{}}
	if len(certs) == 0 {
		return ch
	}
	leaf := certs[0]
	if paths := publicPaths(leaf, certs[1:]); len(paths) > 0 {
		ch.Trust = TrustPublic
		for i, path := range paths {
			c := Chain{}
			for _, ca := range path[1:] {
				c.CAs = append(c.CAs, caKey(ca))
			}
			better := (c.P256() == nil) != (ch.P256() == nil)
			if i == 0 || (better && c.P256() == nil) || (!better && len(c.CAs) < len(ch.CAs)) {
				ch.CAs = c.CAs
			}
		}
		return ch
	}

	ch.Trust = TrustPrivate
	if public || hasPublicPolicy(leaf) {
		ch.Trust = TrustPublic // e.g. a server that forgot its intermediates
	}
	child, used := leaf, map[*x509.Certificate]bool{}
	for len(ch.CAs) < 10 && string(child.RawSubject) != string(child.RawIssuer) {
		var parent *x509.Certificate
		for _, c := range certs[1:] {
			if !used[c] && string(c.RawSubject) == string(child.RawIssuer) {
				parent = c
				break
			}
		}
		if parent == nil {
			alg, bits := signerKey(child)
			if alg == "ec" && ch.Trust != TrustPublic {
				bits = 0 // a private CA may sign with any hash: don't guess its curve
			}
			ch.CAs = append(ch.CAs, CAKey{Name: caName(child.Issuer), Alg: alg, Bits: bits, Inferred: true})
			break
		}
		used[parent] = true
		ch.CAs = append(ch.CAs, caKey(parent))
		child = parent
	}
	return ch
}

func caKey(c *x509.Certificate) CAKey {
	sum := sha256.Sum256(c.Raw)
	alg, bits := PublicKeyInfo(c.PublicKey)
	return CAKey{
		Name: caName(c.Subject), Alg: alg, Bits: bits, FP: hex.EncodeToString(sum[:]),
		Root: string(c.RawSubject) == string(c.RawIssuer),
	}
}

// FromFile reads the chain of a certificate found in a file. others is
// everything in that file: usually the intermediates, or nothing.
func FromFile(cert *x509.Certificate, others []*x509.Certificate) Chain {
	source := "signature"
	for _, c := range others {
		if c.IsCA {
			source = "file"
		}
	}
	return FromCerts(append([]*x509.Certificate{cert}, others...), source)
}

// FromPEM is FromCerts for a PEM bundle (leaf first).
func FromPEM(bundle, source string) (leaf *x509.Certificate, ch Chain, ok bool) {
	certs := ParsePEM([]byte(bundle))
	if len(certs) == 0 {
		return nil, Chain{}, false
	}
	return certs[0], FromCerts(certs, source), true
}

// ParsePEM returns the certificates in a PEM bundle, at most 20.
func ParsePEM(bundle []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for len(certs) < 20 {
		var b *pem.Block
		b, bundle = pem.Decode(bundle)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			certs = append(certs, c)
		}
	}
	return certs
}

// cabfPolicies are the CA/Browser Forum policy OIDs (EV, DV, OV, IV). Only
// publicly trusted CAs put them in certificates.
var cabfPolicies = []asn1.ObjectIdentifier{
	{2, 23, 140, 1, 1}, {2, 23, 140, 1, 2, 1}, {2, 23, 140, 1, 2, 2}, {2, 23, 140, 1, 2, 3},
}

func hasPublicPolicy(leaf *x509.Certificate) bool {
	for _, p := range leaf.PolicyIdentifiers {
		for _, o := range cabfPolicies {
			if p.Equal(o) {
				return true
			}
		}
	}
	return false
}

// publicPaths returns every path from the leaf to a public root.
func publicPaths(leaf *x509.Certificate, others []*x509.Certificate) [][]*x509.Certificate {
	pool := x509.NewCertPool()
	for _, c := range others {
		pool.AddCert(c)
	}
	// Judge the chain at a moment the leaf was valid: an expired cert from a
	// public CA is still a public cert.
	at := time.Now()
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Minute)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{
		Roots: Roots(), Intermediates: pool, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil
	}
	return paths
}
