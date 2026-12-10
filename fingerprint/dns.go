package fingerprint

import (
	"context"
	"net"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

// cnameChain returns every alias on the way from host to its address. The
// standard resolver only reports the last one, which can hide the provider
// (a CDN name that points on to a generic one), so this reads the CNAME
// records out of the resolver's own answers.
func cnameChain(ctx context.Context, host string) []string {
	var mu sync.Mutex
	next := map[string]string{}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if uc, ok := c.(*net.UDPConn); ok {
			return &sniffConn{UDPConn: uc, seen: func(from, to string) {
				mu.Lock()
				next[from] = to
				mu.Unlock()
			}}, nil
		}
		return c, nil
	}}
	_, _ = r.LookupIPAddr(ctx, host)

	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	mu.Lock()
	defer mu.Unlock()
	var out []string
	for at := norm(host); len(out) < 16; {
		to, ok := next[at]
		if !ok {
			break
		}
		out = append(out, to)
		at = to
	}
	if len(out) == 0 { // answered over TCP, or from a hosts file
		if c, err := net.DefaultResolver.LookupCNAME(ctx, host); err == nil && norm(c) != norm(host) && c != "" {
			out = append(out, norm(c))
		}
	}
	return out
}

// sniffConn reports the CNAME records in the DNS answers read through it.
type sniffConn struct {
	*net.UDPConn
	seen func(from, to string)
}

func (c *sniffConn) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	if err == nil {
		readCNAMEs(b[:n], c.seen)
	}
	return n, err
}

func readCNAMEs(msg []byte, seen func(from, to string)) {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil || p.SkipAllQuestions() != nil {
		return
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return
		}
		if h.Type != dnsmessage.TypeCNAME {
			if p.SkipAnswer() != nil {
				return
			}
			continue
		}
		r, err := p.CNAMEResource()
		if err != nil {
			return
		}
		lower := func(n dnsmessage.Name) string { return strings.ToLower(strings.TrimSuffix(n.String(), ".")) }
		seen(lower(h.Name), lower(r.CNAME))
	}
}
