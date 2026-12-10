package fingerprint

// JARM TLS server fingerprinting, a port of Salesforce's reference
// implementation (https://github.com/salesforce/jarm, jarm.py), which is
//
// Copyright (c) 2020, Salesforce.com, Inc. All rights reserved.
// Licensed under the BSD 3-Clause license; see LICENSE-jarm.txt.
//
// JA4S is deliberately not used: it is under the FoxIO License, which does not
// allow it in a commercial product without a separate agreement.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Fingerprints measured from the providers' own sites (December 2026). A CDN
// serves several TLS configurations, so these are examples, and a JARM match
// is only ever a hint.
const (
	jarmCloudflare = "27d40d40d00040d1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c"
	jarmCloudFront = "29d29d00029d29d00041d41d00041db78309d03c04b7072bacbf1ce396279b"
	jarmFastly     = "29d3fd00029d29d00041d41d00041d6b5eefa2404a56c2ced79a0d16afe36c"
	jarmGoogle     = "27d40d40d29d40d1dc42d43d00041ded961c16c68658e95145597cf992c36c"
)

type jarmProbe struct {
	version  uint16 // record and hello version; 0x0304 means TLS 1.3
	noTLS13  bool   // leave the TLS 1.3 cipher suites out
	order    string // cipher order
	grease   bool
	rareALPN bool
	versions int // supported_versions: 0 none, 12 up to TLS 1.2, 13 up to TLS 1.3
	reverse  bool
}

var jarmProbes = []jarmProbe{
	{version: 0x0303, order: "forward", versions: 12, reverse: true},
	{version: 0x0303, order: "reverse", versions: 12},
	{version: 0x0303, order: "top"},
	{version: 0x0303, order: "bottom", rareALPN: true},
	{version: 0x0303, order: "middle", grease: true, rareALPN: true, reverse: true},
	{version: 0x0302, order: "forward"},
	{version: 0x0304, order: "forward", versions: 13, reverse: true},
	{version: 0x0304, order: "reverse", versions: 13},
	{version: 0x0304, order: "forward", noTLS13: true, versions: 13},
	{version: 0x0304, order: "middle", grease: true, versions: 13, reverse: true},
}

var jarmCiphers = []uint16{
	0x0016, 0x0033, 0x0067, 0xc09e, 0xc0a2, 0x009e, 0x0039, 0x006b, 0xc09f, 0xc0a3, 0x009f, 0x0045, 0x00be, 0x0088,
	0x00c4, 0x009a, 0xc008, 0xc009, 0xc023, 0xc0ac, 0xc0ae, 0xc02b, 0xc00a, 0xc024, 0xc0ad, 0xc0af, 0xc02c, 0xc072,
	0xc073, 0xcca9, 0x1302, 0x1301, 0xcc14, 0xc007, 0xc012, 0xc013, 0xc027, 0xc02f, 0xc014, 0xc028, 0xc030, 0xc060,
	0xc061, 0xc076, 0xc077, 0xcca8, 0x1305, 0x1304, 0x1303, 0xcc13, 0xc011, 0x000a, 0x002f, 0x003c, 0xc09c, 0xc0a0,
	0x009c, 0x0035, 0x003d, 0xc09d, 0xc0a1, 0x009d, 0x0041, 0x00ba, 0x0084, 0x00c0, 0x0007, 0x0004, 0x0005,
}

// jarmCipherIndex is the order ciphers are numbered in for the hash.
var jarmCipherIndex = []uint16{
	0x0004, 0x0005, 0x0007, 0x000a, 0x0016, 0x002f, 0x0033, 0x0035, 0x0039, 0x003c, 0x003d, 0x0041, 0x0045, 0x0067,
	0x006b, 0x0084, 0x0088, 0x009a, 0x009c, 0x009d, 0x009e, 0x009f, 0x00ba, 0x00be, 0x00c0, 0x00c4, 0xc007, 0xc008,
	0xc009, 0xc00a, 0xc011, 0xc012, 0xc013, 0xc014, 0xc023, 0xc024, 0xc027, 0xc028, 0xc02b, 0xc02c, 0xc02f, 0xc030,
	0xc060, 0xc061, 0xc072, 0xc073, 0xc076, 0xc077, 0xc09c, 0xc09d, 0xc09e, 0xc09f, 0xc0a0, 0xc0a1, 0xc0a2, 0xc0a3,
	0xc0ac, 0xc0ad, 0xc0ae, 0xc0af, 0xcc13, 0xcc14, 0xcca8, 0xcca9, 0x1301, 0x1302, 0x1303, 0x1304, 0x1305,
}

// JARM fingerprints the TLS server at addr with ten handshakes it never
// completes. It returns "" when the server stops answering or answers none.
func JARM(ctx context.Context, host, addr string, timeout time.Duration) string {
	raw := make([]string, len(jarmProbes))
	answered := false
	for i, p := range jarmProbes {
		data, err := jarmSend(ctx, addr, p.hello(host), timeout)
		if err != nil {
			return ""
		}
		raw[i] = jarmParse(data)
		answered = answered || raw[i] != "|||"
	}
	if !answered {
		return ""
	}
	return jarmHash(raw)
}

// jarmSend returns the first bytes of the answer, nil when the server closed
// the connection without one, and an error when it can't be reached or is silent.
func jarmSend(ctx context.Context, addr string, hello []byte, timeout time.Duration) ([]byte, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dl, _ := dctx.Deadline()
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(hello); err != nil {
		return nil, nil
	}
	// The reference does one recv(1484). Read on until the first record is
	// complete instead, so a split segment doesn't change the fingerprint.
	buf := make([]byte, 1484)
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil {
			var ne net.Error
			if n == 0 && errors.As(err, &ne) && ne.Timeout() {
				return nil, err
			}
			break
		}
		if n >= 5 && n >= 5+int(binary.BigEndian.Uint16(buf[3:5])) {
			break
		}
	}
	return buf[:n], nil
}

func u16(b []byte, v ...uint16) []byte {
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

func tlsExt(b []byte, typ uint16, data []byte) []byte {
	return append(u16(b, typ, uint16(len(data))), data...)
}

func grease() uint16 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	v := uint16(b[0]&0xf0 | 0x0a)
	return v<<8 | v
}

func reorder[T any](in []T, order string) []T {
	n := len(in)
	rev := make([]T, n)
	for i, v := range in {
		rev[n-1-i] = v
	}
	switch order {
	case "reverse":
		return rev
	case "bottom":
		return in[(n+1)/2:]
	case "top": // middle item first, then the top half backwards
		return rev[n/2:]
	case "middle":
		out := make([]T, 0, n)
		m := n / 2
		if n%2 == 1 {
			out = append(out, in[m])
			for i := 1; i <= m; i++ {
				out = append(out, in[m+i], in[m-i])
			}
		} else {
			for i := 1; i <= m; i++ {
				out = append(out, in[m-1+i], in[m-i])
			}
		}
		return out
	}
	return in
}

func (p jarmProbe) hello(host string) []byte {
	random := make([]byte, 96)
	_, _ = rand.Read(random)

	recVer, helloVer := p.version, p.version
	if p.version == 0x0304 {
		recVer, helloVer = 0x0301, 0x0303
	}

	var ciphers []uint16
	for _, c := range jarmCiphers {
		if !p.noTLS13 || c>>8 != 0x13 {
			ciphers = append(ciphers, c)
		}
	}
	ciphers = reorder(ciphers, p.order)
	if p.grease {
		ciphers = append([]uint16{grease()}, ciphers...)
	}

	var ext []byte
	if p.grease {
		ext = u16(ext, grease(), 0)
	}
	sni := u16(nil, uint16(len(host)+3))
	sni = append(sni, 0)
	sni = u16(sni, uint16(len(host)))
	ext = tlsExt(ext, 0x0000, append(sni, host...))
	ext = tlsExt(ext, 0x0017, nil)
	ext = tlsExt(ext, 0x0001, []byte{1})
	ext = tlsExt(ext, 0xff01, []byte{0})
	ext = tlsExt(ext, 0x000a, u16(nil, 8, 0x001d, 0x0017, 0x0018, 0x0019))
	ext = tlsExt(ext, 0x000b, []byte{1, 0})
	ext = tlsExt(ext, 0x0023, nil)

	alpns := []string{"http/0.9", "http/1.0", "http/1.1", "spdy/1", "spdy/2", "spdy/3", "h2", "h2c", "hq"}
	if p.rareALPN {
		alpns = []string{"http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq"}
	}
	if p.reverse {
		alpns = reorder(alpns, "reverse")
	}
	var al []byte
	for _, a := range alpns {
		al = append(append(al, byte(len(a))), a...)
	}
	ext = tlsExt(ext, 0x0010, append(u16(nil, uint16(len(al))), al...))
	ext = tlsExt(ext, 0x000d, u16(nil, 0x12, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201))

	var ks []byte
	if p.grease {
		ks = append(u16(ks, grease(), 1), 0)
	}
	ks = append(u16(ks, 0x001d, 32), random[64:96]...)
	ext = tlsExt(ext, 0x0033, append(u16(nil, uint16(len(ks))), ks...))
	ext = tlsExt(ext, 0x002d, []byte{1, 1})

	if p.versions != 0 {
		vs := []uint16{0x0301, 0x0302, 0x0303}
		if p.versions == 13 {
			vs = append(vs, 0x0304)
		}
		if p.reverse {
			vs = reorder(vs, "reverse")
		}
		if p.grease {
			vs = append([]uint16{grease()}, vs...)
		}
		ext = tlsExt(ext, 0x002b, append([]byte{byte(2 * len(vs))}, u16(nil, vs...)...))
	}

	body := append(u16(nil, helloVer), random[:32]...)
	body = append(append(body, 32), random[32:64]...)
	body = u16(body, uint16(2*len(ciphers)))
	body = u16(body, ciphers...)
	body = append(body, 1, 0)
	body = append(u16(body, uint16(len(ext))), ext...)

	hs := append([]byte{1, 0}, u16(nil, uint16(len(body)))...)
	hs = append(hs, body...)
	rec := append([]byte{22}, u16(nil, recVer, uint16(len(hs)))...)
	return append(rec, hs...)
}

// jarmParse reduces a ServerHello to "cipher|version|alpn|extensions".
func jarmParse(d []byte) string {
	const none = "|||"
	if len(d) < 46 || d[0] != 22 || d[5] != 2 {
		return none
	}
	helloLen := int(binary.BigEndian.Uint16(d[3:5]))
	sid := int(d[43])
	if len(d) < sid+46 {
		return none
	}
	out := hex.EncodeToString(d[sid+44:sid+46]) + "|" + hex.EncodeToString(d[9:11]) + "|"

	// No extensions: the next handshake message follows directly.
	if len(d) < sid+53 || d[sid+47] == 11 || sid+42 >= helloLen ||
		string(d[sid+50:sid+53]) == "\x0e\xac\x0b" || (len(d) >= 85 && string(d[82:85]) == "\x0f\xf0\x0b") {
		return out + "|"
	}
	at := sid + 49
	end := at + int(binary.BigEndian.Uint16(d[sid+47:sid+49])) - 1
	var types []string
	alpn := ""
	seenALPN := false
	for at < end {
		if at+4 > len(d) {
			return none
		}
		n := int(binary.BigEndian.Uint16(d[at+2 : at+4]))
		typ := hex.EncodeToString(d[at : at+2])
		val := d[at+4 : min(at+4+n, len(d))]
		if typ == "0010" && !seenALPN {
			seenALPN = true
			if len(val) > 3 {
				alpn = string(val[3:])
			}
		}
		types = append(types, typ)
		at += 4 + n
	}
	return out + alpn + "|" + strings.Join(types, "-")
}

// jarmHash is JARM's fuzzy hash: 3 characters per probe for the cipher and
// version picked, then 32 of the SHA-256 of all ALPNs and extensions.
func jarmHash(raw []string) string {
	var fuzzy, rest strings.Builder
	for _, r := range raw {
		f := strings.SplitN(r, "|", 4)
		if f[0] == "" {
			fuzzy.WriteString("00")
		} else {
			idx := 1
			for _, c := range jarmCipherIndex {
				if fmt.Sprintf("%04x", c) == f[0] {
					break
				}
				idx++
			}
			fmt.Fprintf(&fuzzy, "%02x", idx)
		}
		if len(f[1]) == 4 && f[1][3] >= '0' && f[1][3] <= '5' {
			fuzzy.WriteByte("abcdef"[f[1][3]-'0'])
		} else {
			fuzzy.WriteByte('0')
		}
		rest.WriteString(f[2])
		rest.WriteString(f[3])
	}
	sum := sha256.Sum256([]byte(rest.String()))
	return fuzzy.String() + hex.EncodeToString(sum[:])[:32]
}
