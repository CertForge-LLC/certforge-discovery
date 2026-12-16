package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/certforge-llc/certforge-discovery/cachain"
	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// DefaultLivePorts are the ports a live check tries when CertGov does not
// name any. All of them speak TLS from the first byte (no STARTTLS or RDP
// negotiation needed): HTTPS, alternate HTTPS, SMTPS/submissions, IMAPS,
// POP3S, LDAPS and SIP over TLS.
var DefaultLivePorts = []string{"443", "8443", "465", "993", "995", "636", "5061"}

// httpPorts are the live ports worth an HTTP fingerprint probe; the others
// carry mail, LDAP or SIP, where an HTTP request only costs a timeout.
var httpPorts = map[string]bool{"443": true, "8443": true}

// CheckLiveHost resolves host and does a TLS handshake with SNI set to host on
// each of ports (DefaultLivePorts when empty), reporting the leaf certificate
// served, its post-quantum readiness and what is serving it. Unlike CertGov's
// cloud check, the agent dials private addresses: that is why it runs inside
// the network.
//
// The top-level result is the first port in the list that served a
// certificate (443 when it does), so CertGov servers that read one result per
// host keep working. Every other port that served a certificate is listed in
// OtherPorts.
func CheckLiveHost(ctx context.Context, host string, ports []string, pqc PQCOptions, fp *fingerprint.Options) client.LiveHostResult {
	if len(ports) == 0 {
		ports = DefaultLivePorts
	}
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

	results := make([]client.LiveHostResult, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The first port gets the full treatment (two addresses, 8s); the
			// extra ports one address and a shorter timeout, so a host with
			// nothing on them does not slow the run down.
			maxAddrs, timeout := 1, 4*time.Second
			if i == 0 {
				maxAddrs, timeout = 2, 8*time.Second
			}
			pfp := fp
			if !httpPorts[port] {
				pfp = nil
			}
			results[i] = checkLivePort(ctx, host, port, addrs, maxAddrs, timeout, pqc, pfp)
		}()
	}
	wg.Wait()

	primary := -1
	for i := range results {
		if results[i].Status == "serving" {
			primary = i
			break
		}
	}
	if primary < 0 {
		return results[0] // the first port's error says why
	}
	r = results[primary]
	for i := range results {
		if i != primary && results[i].Status == "serving" {
			r.OtherPorts = append(r.OtherPorts, results[i])
		}
	}
	return r
}

func checkLivePort(ctx context.Context, host, port string, addrs []net.IPAddr, maxAddrs int, timeout time.Duration, pqc PQCOptions, fp *fingerprint.Options) client.LiveHostResult {
	r := client.LiveHostResult{Host: host}
	var lastErr error
	for i, a := range addrs {
		if i == maxAddrs {
			break
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{},
			Config: &tls.Config{ //nolint:gosec
				InsecureSkipVerify: true, // we record whatever is served, trusted or not
				ServerName:         host,
			},
		}
		conn, err := dialer.DialContext(dctx, "tcp", net.JoinHostPort(a.IP.String(), port))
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
		r.Addr = net.JoinHostPort(host, port)
		r.Serial = strings.ToLower(leaf.SerialNumber.Text(16))
		r.FP = certFingerprint(leaf)
		r.NotBefore, r.NotAfter = &nb, &na
		r.Issuer = certIssuerName(leaf)
		r.PQC, r.Device = inspect(ctx, host, port, served, state, 4*time.Second, pqc, fp)
		chain := cachain.FromCerts(certs, "served")
		r.Chain = &chain
		return r
	}
	r.Status = "unreachable"
	r.Error = shortNetErr(lastErr, port)
	return r
}

func shortNetErr(err error, port string) string {
	if err == nil {
		return "connection failed"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return "timed out on port " + port
	case strings.Contains(msg, "connection refused"):
		return "connection refused on port " + port
	case strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable"):
		return "no route to host"
	case strings.Contains(msg, "handshake") || strings.Contains(msg, "tls:"):
		return "TLS handshake failed"
	case strings.Contains(msg, "reset by peer") || strings.Contains(msg, "EOF"):
		return "connection reset during TLS handshake"
	}
	return "connection failed"
}
