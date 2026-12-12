package scan

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// PQCOptions controls the post-quantum readiness probes run on each TLS endpoint.
type PQCOptions struct {
	Enabled bool // probe hybrid ML-KEM key exchange (extra handshakes per TLS 1.3 endpoint)
	MLDSA   bool // also probe whether the endpoint accepts ML-DSA signatures (2 raw handshakes)

	// HostLibs are the TLS libraries found on the agent host. They refine the
	// readiness of endpoints served from this same host.
	HostLibs []client.CryptoLib
}

// hybridGroups are the post-quantum hybrid key exchanges we test, most deployed first.
var hybridGroups = []tls.CurveID{
	tls.X25519MLKEM768,     // Chrome, Firefox, Cloudflare, OpenSSL 3.5 default
	tls.SecP256r1MLKEM768,  // FIPS-friendly hybrid
	tls.SecP384r1MLKEM1024, // CNSA 2.0 level
}

// ML-DSA TLS SignatureScheme code points (draft-ietf-tls-mldsa).
var mldsaSchemes = []uint16{0x0904, 0x0905, 0x0906}

// bogusScheme is a private-use code point no server implements. A server that
// "accepts" it ignores signature_algorithms, so its ML-DSA answer means nothing.
const bogusScheme uint16 = 0xfe7f

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	}
	return ""
}

// probePQC runs the PQC probes against addr. state is the result of the normal
// discovery handshake (Go offers X25519MLKEM768 first by default, like browsers).
func probePQC(ctx context.Context, addr, sni string, state tls.ConnectionState, timeout time.Duration, opts PQCOptions, sameHost bool) *client.PQCInfo {
	info := &client.PQCInfo{
		TLSVersion:  tlsVersionString(state.Version),
		KeyExchange: curveName(state.CurveID),
	}
	if sameHost {
		info.CryptoLibs = opts.HostLibs
	}
	if state.Version == tls.VersionTLS13 {
		for _, g := range hybridGroups {
			if g == state.CurveID || handshakeWithGroup(ctx, addr, sni, g, timeout) {
				info.HybridGroups = append(info.HybridGroups, g.String())
			}
		}
		if opts.MLDSA {
			info.MLDSA = probeMLDSA(ctx, addr, sni, timeout)
		}
	}
	info.Readiness = Readiness(info)
	info.KeyExchangeReadiness = info.Readiness
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		info.CertSignature = certSignatureAlgorithm(leaf)
		info.CertReadiness = CertPQCReadiness(leaf)
	}
	if info.MLDSA == "accepted" {
		info.CertReadiness = client.PQCCertSigned // also serves an ML-DSA cert to PQC clients
	}
	return info
}

func curveName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	return id.String()
}

// Readiness turns probe results into the key exchange readiness level.
func Readiness(info *client.PQCInfo) string {
	switch {
	case len(info.HybridGroups) > 0:
		return client.PQCActive
	case info.TLSVersion != "" && info.TLSVersion != "1.3":
		return client.PQCLegacy
	}
	if len(info.CryptoLibs) > 0 {
		for _, l := range info.CryptoLibs {
			if l.MLKEM {
				return client.PQCConfigChange
			}
		}
		return client.PQCUpgradeNeeded
	}
	if info.TLSVersion == "1.3" {
		return client.PQCTLS13NoPQC
	}
	return client.PQCUnknown
}

// handshakeWithGroup reports whether the endpoint completes a TLS 1.3
// handshake when the only key exchange offered is g. A HelloRetryRequest for
// g is handled by crypto/tls and still counts as support.
func handshakeWithGroup(ctx context.Context, addr, sni string, g tls.CurveID, timeout time.Duration) bool {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{ //nolint:gosec
			InsecureSkipVerify: true, // readiness probe, not trust check
			ServerName:         sni,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{g},
		},
	}
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().CurveID == g
}

// probeMLDSA asks whether the endpoint has an ML-DSA certificate, by offering
// only ML-DSA in signature_algorithms. A server picks its certificate before
// sending ServerHello, so ServerHello means yes and a handshake_failure alert
// means no. A control hello with a bogus scheme rules out servers that ignore
// the extension.
func probeMLDSA(ctx context.Context, addr, sni string, timeout time.Duration) string {
	ok, err := probeSigSchemes(ctx, addr, sni, mldsaSchemes, timeout)
	if err != nil {
		return "inconclusive"
	}
	if !ok {
		return "rejected"
	}
	ctrl, err := probeSigSchemes(ctx, addr, sni, []uint16{bogusScheme}, timeout)
	if err != nil || ctrl {
		return "inconclusive"
	}
	return "accepted"
}

var errHRR = errors.New("hello retry request")

// hrrRandom is the fixed ServerHello.random that marks a HelloRetryRequest (RFC 8446 4.1.3).
var hrrRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// probeSigSchemes sends a TLS 1.3 ClientHello offering only schemes and
// reports whether the server answered with a ServerHello (true) or an alert (false).
func probeSigSchemes(ctx context.Context, addr, sni string, schemes []uint16, timeout time.Duration) (bool, error) {
	hello, err := buildClientHello(sni, schemes)
	if err != nil {
		return false, err
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(hello); err != nil {
		return false, err
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return false, err
	}
	switch hdr[0] {
	case 21: // alert
		return false, nil
	case 22: // handshake
		// type(1) len(3) legacy_version(2) random(32)
		body := make([]byte, 38)
		if _, err := io.ReadFull(conn, body); err != nil {
			return false, err
		}
		if body[0] != 2 {
			return false, fmt.Errorf("unexpected handshake type %d", body[0])
		}
		if bytes.Equal(body[6:38], hrrRandom) {
			return false, errHRR
		}
		return true, nil
	}
	return false, fmt.Errorf("unexpected record type %d", hdr[0])
}

// buildClientHello builds a minimal TLS 1.3 ClientHello record with an X25519
// key share and the given signature schemes.
func buildClientHello(sni string, schemes []uint16) ([]byte, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	u16 := func(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
	ext := func(b []byte, typ uint16, data []byte) []byte {
		b = u16(b, int(typ))
		b = u16(b, len(data))
		return append(b, data...)
	}

	var exts []byte
	if sni != "" && net.ParseIP(sni) == nil {
		name := []byte(sni)
		var d []byte
		d = u16(d, len(name)+3)
		d = append(d, 0) // host_name
		d = u16(d, len(name))
		d = append(d, name...)
		exts = ext(exts, 0x0000, d)
	}
	exts = ext(exts, 0x002b, []byte{2, 0x03, 0x04})                // supported_versions: TLS 1.3
	exts = ext(exts, 0x000a, []byte{0, 4, 0x00, 0x1d, 0x00, 0x17}) // supported_groups: x25519, secp256r1
	pub := key.PublicKey().Bytes()
	var ks []byte
	ks = u16(ks, 4+len(pub))
	ks = u16(ks, 0x001d)
	ks = u16(ks, len(pub))
	ks = append(ks, pub...)
	exts = ext(exts, 0x0033, ks) // key_share
	var sa []byte
	sa = u16(sa, 2*len(schemes))
	for _, s := range schemes {
		sa = u16(sa, int(s))
	}
	exts = ext(exts, 0x000d, sa)           // signature_algorithms
	exts = ext(exts, 0x002d, []byte{1, 1}) // psk_key_exchange_modes: psk_dhe_ke

	random := make([]byte, 32)
	sessID := make([]byte, 32)
	_, _ = rand.Read(random)
	_, _ = rand.Read(sessID)

	var body []byte
	body = u16(body, 0x0303)
	body = append(body, random...)
	body = append(body, byte(len(sessID)))
	body = append(body, sessID...)
	body = append(body, 0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03) // TLS 1.3 cipher suites
	body = append(body, 1, 0)                                     // null compression
	body = u16(body, len(exts))
	body = append(body, exts...)

	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{22, 0x03, 0x01}
	rec = u16(rec, len(hs))
	return append(rec, hs...), nil
}
