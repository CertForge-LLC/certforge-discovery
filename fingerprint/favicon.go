package fingerprint

import (
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"strings"
)

// FaviconHash is Shodan's http.favicon.hash: MurmurHash3 (x86, 32 bit, seed 0)
// of the icon's base64 text, wrapped at 76 characters like Python's
// base64.encodebytes.
func FaviconHash(icon []byte) int32 {
	s := base64.StdEncoding.EncodeToString(icon)
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76])
		b.WriteByte('\n')
		s = s[76:]
	}
	if s != "" {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return int32(murmur3([]byte(b.String()), 0))
}

func murmur3(data []byte, seed uint32) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := seed
	n := uint32(len(data))
	for len(data) >= 4 {
		k := binary.LittleEndian.Uint32(data) * c1
		h ^= bits.RotateLeft32(k, 15) * c2
		h = bits.RotateLeft32(h, 13)*5 + 0xe6546b64
		data = data[4:]
	}
	var k uint32
	switch len(data) {
	case 3:
		k ^= uint32(data[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(data[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(data[0])
		h ^= bits.RotateLeft32(k*c1, 15) * c2
	}
	h ^= n
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	return h ^ h>>16
}
