package cachain_test

import (
	"testing"

	"github.com/certforge-llc/certforge-discovery/cachain"
	ct "github.com/certforge-llc/certforge-discovery/cachain/chaintest"
)

func TestChainKeys(t *testing.T) {
	root384 := ct.CA(t, "Root 384", ct.Key(t, "p384"), nil)
	root256 := ct.CA(t, "Root 256", ct.Key(t, "p256"), nil)
	rootRSA := ct.CA(t, "Root RSA", ct.Key(t, "rsa"), nil)
	private := ct.CA(t, "Corp Root", ct.Key(t, "p256"), nil)
	ct.Trust(t, root384, root256, rootRSA)

	int256 := ct.CA(t, "Int 256", ct.Key(t, "p256"), root384)
	int384 := ct.CA(t, "Int 384", ct.Key(t, "p384"), root384)
	int384u256 := ct.CA(t, "Int 384 under 256", ct.Key(t, "p384"), root256)
	intRSA := ct.CA(t, "Int RSA", ct.Key(t, "rsa"), rootRSA)
	// root384's key cross-signed by the P-256 root: an older way up.
	cross := ct.CA(t, "Root 384", root384.Key, root256)

	for _, tc := range []struct {
		name  string
		certs []*ct.Cert
		bad   string // CA to blame, "" = fine
		trust string
	}{
		{"P-256 intermediate", []*ct.Cert{ct.Leaf(t, "a.test", "rsa", int256, 30), int256}, "Int 256", "public"},
		{"P-256 root the server did not send", []*ct.Cert{ct.Leaf(t, "b.test", "p384", int384u256, 30), int384u256}, "Root 256", "public"},
		{"P-384 chain with a P-256 leaf", []*ct.Cert{ct.Leaf(t, "c.test", "p256", int384, 30), int384}, "", "public"},
		{"RSA chain", []*ct.Cert{ct.Leaf(t, "d.test", "p256", intRSA, 30), intRSA}, "", "public"},
		{"P-256 cross-sign with a clean path", []*ct.Cert{ct.Leaf(t, "e.test", "p384", int384, 30), int384, cross}, "", "public"},
		{"private CA", []*ct.Cert{ct.Leaf(t, "f.test", "p256", private, 30), private}, "Corp Root", "private"},
	} {
		ch := cachain.FromCerts(ct.List(tc.certs...), "served")
		got := ""
		if k := ch.P256(); k != nil {
			got = k.Name
		}
		if got != tc.bad || ch.Trust != tc.trust {
			t.Errorf("%s: P-256 CA %q trust %q, want %q %q (chain %+v)", tc.name, got, ch.Trust, tc.bad, tc.trust, ch.CAs)
		}
	}

	// Only a cross-sign to a root the store no longer has the other of.
	ct.Trust(t, root256)
	if k := cachain.FromCerts(ct.List(ct.Leaf(t, "g.test", "p384", int384, 30), int384, cross), "served").P256(); k == nil || k.Name != "Root 256" {
		t.Errorf("cross-sign as the only path: P-256 CA = %+v, want Root 256", k)
	}

	// From the leaf alone (CT logs), the signature names the issuer's curve.
	for _, tc := range []struct {
		parent *ct.Cert
		want   string
	}{{int256, "ecdsa-p256"}, {int384, "ecdsa-p384"}, {intRSA, "rsa"}} {
		ch := cachain.FromCTLeaf(ct.Leaf(t, "h.test", "rsa", tc.parent, 30).Certificate)
		if len(ch.CAs) != 1 || ch.CAs[0].Token() != tc.want || !ch.CAs[0].Inferred || ch.Trust != "public" {
			t.Errorf("leaf of %s: %+v, want one inferred %s", tc.parent.Subject.CommonName, ch, tc.want)
		}
	}
	// A private CA may sign with any hash, so its curve is not guessed.
	if ch := cachain.FromCerts(ct.List(ct.Leaf(t, "i.test", "rsa", private, 30)), "served"); ch.P256() != nil {
		t.Errorf("guessed a private CA's curve: %+v", ch.CAs)
	}
}

// The compiled-in root list loads and has the roots the 2027 rule is about.
func TestRoots(t *testing.T) {
	if n := len(cachain.Roots().Subjects()); n < 100 { //nolint:staticcheck // not a system pool
		t.Errorf("%d public roots", n)
	}
}

func TestFromFile(t *testing.T) {
	root := ct.CA(t, "Root 384", ct.Key(t, "p384"), nil)
	ct.Trust(t, root)
	inter := ct.CA(t, "Int 256", ct.Key(t, "p256"), root)
	leaf := ct.Leaf(t, "file.test", "rsa", inter, 30)
	full := cachain.FromFile(leaf.Certificate, cachain.ParsePEM([]byte(ct.PEM(leaf, inter))))
	if full.Source != "file" || full.P256() == nil || full.Trust != "public" {
		t.Errorf("full chain file = %+v", full)
	}
	if alone := cachain.FromFile(leaf.Certificate, cachain.ParsePEM([]byte(ct.PEM(leaf)))); alone.Source != "signature" {
		t.Errorf("leaf-only file = %+v", alone)
	}
}
