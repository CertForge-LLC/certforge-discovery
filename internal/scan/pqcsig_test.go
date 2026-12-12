package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// fakeCert builds a certificate DER with the given signature and key OIDs.
// The signature and key bytes are filler: only the algorithms are read.
func fakeCert(t *testing.T, sigOID, keyOID asn1.ObjectIdentifier) *x509.Certificate {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "pqc.test"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	type spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	type validity struct{ NotBefore, NotAfter time.Time }
	tbs, err := asn1.Marshal(struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   *big.Int
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity validity
		Subject  asn1.RawValue
		SPKI     spki
	}{
		Version:  2,
		Serial:   big.NewInt(7),
		SigAlg:   pkix.AlgorithmIdentifier{Algorithm: sigOID},
		Issuer:   asn1.RawValue{FullBytes: name},
		Validity: validity{time.Now().Add(-time.Hour).UTC().Truncate(time.Second), time.Now().Add(time.Hour).UTC().Truncate(time.Second)},
		Subject:  asn1.RawValue{FullBytes: name},
		SPKI:     spki{pkix.AlgorithmIdentifier{Algorithm: keyOID}, asn1.BitString{Bytes: make([]byte, keyLen(keyOID)), BitLength: 8 * keyLen(keyOID)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: sigOID}, asn1.BitString{Bytes: make([]byte, 64), BitLength: 512}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return cert
}

// keyLen is the real public key size for the algorithm, since newer Go
// versions parse ML-DSA keys and reject a wrong length.
func keyLen(oid asn1.ObjectIdentifier) int {
	switch oid.String() {
	case "2.16.840.1.101.3.4.3.17":
		return 1312 // ML-DSA-44
	case "2.16.840.1.101.3.4.3.18":
		return 1952 // ML-DSA-65
	case "2.16.840.1.101.3.4.3.19":
		return 2592 // ML-DSA-87
	case "2.16.840.1.101.3.4.3.20":
		return 32 // SLH-DSA-SHA2-128s
	}
	return 64
}

var (
	oidMLDSA65     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidSLHDSA      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
	oidComposite   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

func TestCertPQCReadinessMLDSA(t *testing.T) {
	c := fakeCert(t, oidMLDSA65, oidMLDSA65)
	if got := CertPQCReadiness(c); got != client.PQCCertSigned {
		t.Errorf("readiness = %q, want %q", got, client.PQCCertSigned)
	}
	if got := certSignatureAlgorithm(c); got != "ML-DSA-65" {
		t.Errorf("signature = %q", got)
	}
	if alg, _ := certKeyInfo(c); alg != "ml-dsa-65" {
		t.Errorf("key alg = %q", alg)
	}
}

func TestCertPQCReadinessSLHDSAAndComposite(t *testing.T) {
	if got := CertPQCReadiness(fakeCert(t, oidSLHDSA, oidMLDSA65)); got != client.PQCCertSigned {
		t.Errorf("SLH-DSA signed: %q", got)
	}
	c := fakeCert(t, oidComposite, oidComposite)
	if got := CertPQCReadiness(c); got != client.PQCCertSigned {
		t.Errorf("composite: %q", got)
	}
	if got := certSignatureAlgorithm(c); got != "Composite-ML-DSA(1.3.6.1.5.5.7.6.45)" {
		t.Errorf("composite name = %q", got)
	}
}

// A PQC key signed by a classical CA is not a PQC certificate yet.
func TestCertPQCReadinessMixedNeedsReissue(t *testing.T) {
	if got := CertPQCReadiness(fakeCert(t, oidECDSASHA256, oidMLDSA65)); got != client.PQCCertReissue {
		t.Errorf("classical signature over PQC key: %q", got)
	}
}

func TestCertPQCReadinessClassical(t *testing.T) {
	leaf, err := x509.ParseCertificate(testCert(t).Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := CertPQCReadiness(leaf); got != client.PQCCertReissue {
		t.Errorf("ECDSA cert: %q", got)
	}
	if got := certSignatureAlgorithm(leaf); got != "ECDSA-SHA256" {
		t.Errorf("signature = %q", got)
	}
}

// Key exchange and certificate signature are separate signals: an endpoint can
// have hybrid ML-KEM on and still need a certificate re-issue.
func TestScanReportsBothSignals(t *testing.T) {
	port := startTLS(t, &tls.Config{MinVersion: tls.VersionTLS13})
	certs := probeTLS(context.Background(), "127.0.0.1", port, nil, PQCOptions{Enabled: true}, nil)
	if len(certs) != 1 {
		t.Fatalf("got %d certs", len(certs))
	}
	c := certs[0]
	if c.PQC.KeyExchangeReadiness != client.PQCActive || c.PQC.Readiness != client.PQCActive {
		t.Errorf("key exchange = %q / %q, want %q", c.PQC.KeyExchangeReadiness, c.PQC.Readiness, client.PQCActive)
	}
	if c.PQC.CertReadiness != client.PQCCertReissue || c.PQCCert != client.PQCCertReissue {
		t.Errorf("cert = %q / %q, want %q", c.PQC.CertReadiness, c.PQCCert, client.PQCCertReissue)
	}
	if c.PQC.CertSignature != "ECDSA-SHA256" || c.SignatureAlgorithm != "ECDSA-SHA256" {
		t.Errorf("signature = %q / %q", c.PQC.CertSignature, c.SignatureAlgorithm)
	}
}
