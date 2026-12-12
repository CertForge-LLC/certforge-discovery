package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/certforge-llc/certforge-discovery/cachain"
	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

const tlsConcurrency = 50 // parallel TLS probes; each holds a connection for ≤2s

// ScanTLSTarget connects to each host:port derived from target and returns
// the leaf certificates presented. Handles single hostnames, IPs, and CIDR ranges.
// knownCAs is optional: when non-empty, certs signed by those CAs are tagged IssuerType="internal_ca".
// pqc controls the post-quantum readiness probes recorded on each cert, and fp
// how the device or application serving it is identified (nil = not at all).
func ScanTLSTarget(ctx context.Context, target, ports string, knownCAs []*x509.Certificate, pqc PQCOptions, fp *fingerprint.Options) []client.Cert {
	portList := parsePorts(ports)
	if len(portList) == 0 {
		portList = []string{"443"}
	}

	hosts, err := expandTarget(target)
	if err != nil {
		log.Printf("[tls] expand %q: %v", target, err)
		return nil
	}

	total := len(hosts)
	if total > 1 {
		log.Printf("[tls] %s: probing %d host(s) on port(s) %s", target, total, ports)
	}

	type result struct {
		idx   int
		certs []client.Cert
	}

	resultsCh := make(chan result, total)
	sem := make(chan struct{}, tlsConcurrency)
	var wg sync.WaitGroup

	for i, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var found []client.Cert
			for _, port := range portList {
				found = append(found, probeTLS(ctx, h, port, knownCAs, pqc, fp)...)
			}
			resultsCh <- result{idx: idx, certs: found}
		}(i, host)
	}

	// Close results channel once all workers finish.
	go func() { wg.Wait(); close(resultsCh) }()

	// Collect results and log progress every 16 completions.
	allCerts := make([][]client.Cert, total)
	done := 0
	totalFound := 0
	for r := range resultsCh {
		allCerts[r.idx] = r.certs
		totalFound += len(r.certs)
		done++
		if total > 16 && done%16 == 0 {
			log.Printf("[tls] %s: %d/%d hosts probed, %d cert(s) found so far", target, done, total, totalFound)
		}
	}

	var certs []client.Cert
	for _, c := range allCerts {
		certs = append(certs, c...)
	}

	if total > 1 {
		log.Printf("[tls] %s: done — %d cert(s) found", target, len(certs))
	}
	return certs
}

func probeTLS(ctx context.Context, host, port string, knownCAs []*x509.Certificate, pqc PQCOptions, fp *fingerprint.Options) []client.Cert {
	timeout := 2 * time.Second
	if net.ParseIP(host) == nil {
		timeout = 10 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, port)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{ //nolint:gosec
			InsecureSkipVerify: true, // intentional — discovering unknown/self-signed certs
			ServerName:         host,
		},
	}
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		if net.ParseIP(host) == nil {
			log.Printf("[tls] %s: %v", addr, err)
		}
		return nil
	}
	state := conn.(*tls.Conn).ConnectionState()
	served := conn.RemoteAddr().String()
	conn.Close()
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	pqcInfo, device := inspect(ctx, host, port, served, state, timeout, pqc, fp)

	var certs []client.Cert
	servedChain := cachain.FromCerts(state.PeerCertificates, "served")
	for i, cert := range state.PeerCertificates {
		if cert.IsCA || cert.NotAfter.Before(time.Now()) {
			continue
		}
		nb := cert.NotBefore
		na := cert.NotAfter
		keyAlg, keyBits := certKeyInfo(cert)
		var chain *cachain.Chain
		if i == 0 { // the chain belongs to the first certificate
			chain = &servedChain
		}
		certs = append(certs, client.Cert{
			Fingerprint:        certFingerprint(cert),
			Serial:             cert.SerialNumber.String(),
			Issuer:             certIssuerName(cert),
			Subject:            cert.Subject.CommonName,
			SANs:               sanList(cert),
			Domain:             host,
			NotBefore:          &nb,
			NotAfter:           &na,
			Source:             "tls_scan",
			SourceDetail:       addr,
			SeenDeployed:       true,
			ScanHosts:          addr,
			EKU:                ekuStrings(cert),
			IssuerType:         issuerTypeFor(cert, knownCAs),
			KeyAlgorithm:       keyAlg,
			KeyBits:            keyBits,
			SignatureAlgorithm: certSignatureAlgorithm(cert),
			PQCCert:            CertPQCReadiness(cert),
			PQC:                pqcInfo,
			Device:             device,
			Chain:              chain,
		})
	}
	return certs
}

// inspect runs the checks that follow a handshake: post-quantum readiness and
// what device or application is answering. They are the same for scan targets
// and live checks. served is the ip:port that answered.
func inspect(ctx context.Context, host, port, served string, state tls.ConnectionState, timeout time.Duration, pqc PQCOptions, fp *fingerprint.Options) (*client.PQCInfo, *fingerprint.Device) {
	ip, _, _ := net.SplitHostPort(served)
	var proc *fingerprint.Process
	if fp != nil {
		proc = endpointProcess(ip, port)
	}
	var info *client.PQCInfo
	if pqc.Enabled {
		if libs, ok := processLibs(proc); ok {
			pqc.HostLibs = libs // the library that endpoint really uses, not all on the host
		} else if proc != nil && proc.TLSLibrary != "" {
			pqc.HostLibs = nil // it uses one we can't judge, so the others say nothing
		}
		info = probePQC(ctx, served, host, state, timeout, pqc, isSameHost(host) || isSameHost(ip))
	}
	if fp == nil {
		return info, nil
	}
	d := fingerprint.Probe(ctx, fingerprint.Target{
		Host: host, Port: port, Addr: served, Cert: state.PeerCertificates[0], Proc: proc,
	}, *fp)
	return info, &d
}

func expandTarget(target string) ([]string, error) {
	if strings.Contains(target, "/") {
		return expandCIDR(target)
	}
	return []string{target}, nil
}

func expandCIDR(cidr string) ([]string, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	ones, bits := network.Mask.Size()
	if bits-ones > 16 {
		return nil, nil // too large — skip silently
	}
	var hosts []string
	for ip = ip.Mask(network.Mask); network.Contains(ip); incrementIP(ip) {
		if ip[len(ip)-1] == 0 || ip[len(ip)-1] == 255 {
			continue
		}
		hosts = append(hosts, ip.String())
	}
	return hosts, nil
}

func incrementIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func parsePorts(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
