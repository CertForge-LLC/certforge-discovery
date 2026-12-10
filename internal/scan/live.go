package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/certforge-llc/certforge-discovery/cachain"
	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// CheckLiveHost resolves host and does a TLS handshake on 443 with SNI set to
// host, reporting the leaf certificate it serves, its post-quantum readiness
// and what is serving it. Unlike CertGov's cloud
// check, the agent dials private addresses: that is why it runs inside the
// network.
func CheckLiveHost(ctx context.Context, host string, pqc PQCOptions, fp *fingerprint.Options) client.LiveHostResult {
	r := client.LiveHostResult{Host: host}
	dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	addrs, err := net.DefaultResolver.LookupIPAddr(dnsCtx, host)
	cancel()
	if err != nil || len(addrs) == 0 {
		r.Status = "unreachable"
		r.Error = "no DNS record"
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && !dnsErr.IsNotFound {
			r.Error = "DNS lookup failed"
		}
		return r
	}
	var lastErr error
	for i, a := range addrs {
		if i == 2 {
			break
		}
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{},
			Config: &tls.Config{ //nolint:gosec
				InsecureSkipVerify: true, // we record whatever is served, trusted or not
				ServerName:         host,
			},
		}
		conn, err := dialer.DialContext(dctx, "tcp", net.JoinHostPort(a.IP.String(), "443"))
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		state := conn.(*tls.Conn).ConnectionState()
		served := conn.RemoteAddr().String()
		certs := state.PeerCertificates
		conn.Close()
		if len(certs) == 0 {
			lastErr = errors.New("no certificate presented")
			continue
		}
		leaf := certs[0]
		nb, na := leaf.NotBefore, leaf.NotAfter
		r.Status = "serving"
		r.Addr = host + ":443"
		r.Serial = strings.ToLower(leaf.SerialNumber.Text(16))
		r.FP = certFingerprint(leaf)
		r.NotBefore, r.NotAfter = &nb, &na
		r.Issuer = certIssuerName(leaf)
		r.PQC, r.Device = inspect(ctx, host, "443", served, state, 4*time.Second, pqc, fp)
		chain := cachain.FromCerts(certs, "served")
		r.Chain = &chain
		return r
	}
	r.Status = "unreachable"
	r.Error = shortNetErr(lastErr)
	return r
}

func shortNetErr(err error) string {
	if err == nil {
		return "connection failed"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return "timed out on port 443"
	case strings.Contains(msg, "connection refused"):
		return "connection refused on port 443"
	case strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable"):
		return "no route to host"
	case strings.Contains(msg, "handshake") || strings.Contains(msg, "tls:"):
		return "TLS handshake failed"
	case strings.Contains(msg, "reset by peer") || strings.Contains(msg, "EOF"):
		return "connection reset during TLS handshake"
	}
	return "connection failed"
}
