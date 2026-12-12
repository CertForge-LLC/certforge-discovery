package scan

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"

	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// pqcAlgs names the post-quantum and composite (PQ + classical) algorithm OIDs
// that can appear as a certificate's signature or public key algorithm.
var pqcAlgs = map[string]string{
	// ML-DSA (FIPS 204, RFC 9881)
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	// HashML-DSA
	"2.16.840.1.101.3.4.3.32": "HashML-DSA-44",
	"2.16.840.1.101.3.4.3.33": "HashML-DSA-65",
	"2.16.840.1.101.3.4.3.34": "HashML-DSA-87",
	// SLH-DSA (FIPS 205, RFC 9909)
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

// pqcAlgPrefixes are OID arcs for composite ML-DSA signatures
// (draft-ietf-lamps-pq-composite-sigs, and the earlier Entrust test arc).
var pqcAlgPrefixes = map[string]string{
	"1.3.6.1.5.5.7.6.":          "Composite-ML-DSA",
	"2.16.840.1.114027.80.8.1.": "Composite-ML-DSA",
}

// pqcAlgName returns the name of a post-quantum or composite algorithm OID, or "".
func pqcAlgName(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if n, ok := pqcAlgs[s]; ok {
		return n
	}
	for p, n := range pqcAlgPrefixes {
		if strings.HasPrefix(s, p) {
			// 1.3.6.1.5.5.7.6.x also holds non-signature algorithms below 37.
			if p == "1.3.6.1.5.5.7.6." && !compositeArc(s[len(p):]) {
				continue
			}
			return n + "(" + s + ")"
		}
	}
	return ""
}

func compositeArc(rest string) bool {
	var n int
	for _, ch := range rest {
		if ch < '0' || ch > '9' {
			return false
		}
		n = n*10 + int(ch-'0')
	}
	return rest != "" && n >= 37 && n <= 60
}

// certSigOID is the outer signatureAlgorithm of a certificate.
func certSigOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	var c struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(raw, &c); err != nil {
		return nil, false
	}
	return c.Alg.Algorithm, true
}

// spkiOID is the algorithm of a SubjectPublicKeyInfo.
func spkiOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	var k struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(raw, &k); err != nil {
		return nil, false
	}
	return k.Alg.Algorithm, true
}

// pqcKeyName is the post-quantum name of the certificate's public key, or "".
func pqcKeyName(cert *x509.Certificate) string {
	if oid, ok := spkiOID(cert.RawSubjectPublicKeyInfo); ok {
		return pqcAlgName(oid)
	}
	return ""
}

// certSignatureAlgorithm names the algorithm the issuer signed the certificate with.
func certSignatureAlgorithm(cert *x509.Certificate) string {
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}
	oid, ok := certSigOID(cert.Raw)
	if !ok {
		return ""
	}
	if n := pqcAlgName(oid); n != "" {
		return n
	}
	return oid.String()
}

// CertPQCReadiness says whether the certificate itself is post-quantum: both
// its key and the issuer's signature use ML-DSA, SLH-DSA or a composite
// ML-DSA algorithm. Anything else needs a re-issue from a CA that can sign
// with one, which is separate from turning on hybrid key exchange.
func CertPQCReadiness(cert *x509.Certificate) string {
	sigOID, ok := certSigOID(cert.Raw)
	if !ok {
		return client.PQCUnknown
	}
	if pqcAlgName(sigOID) != "" && pqcKeyName(cert) != "" {
		return client.PQCCertSigned
	}
	return client.PQCCertReissue
}
