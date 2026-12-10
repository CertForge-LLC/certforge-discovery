package fingerprint

import (
	_ "embed"
	"net"
	"net/netip"
	"strings"
)

// ipranges.txt is written by refresh-ipranges.sh from each provider's
// published list.
//
//go:embed ipranges.txt
var ipRangesTxt string

var ipRanges = parseRanges(ipRangesTxt)

func parseRanges(txt string) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for _, line := range strings.Split(txt, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if p, err := netip.ParsePrefix(f[1]); err == nil {
			out[f[0]] = append(out[f[0]], p.Masked())
		}
	}
	return out
}

// InRange reports whether ip is in the named provider's published ranges.
func InRange(set string, ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range ipRanges[set] {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
