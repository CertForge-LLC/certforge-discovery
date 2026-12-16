package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// Write writes certs to w in the format determined by filename extension.
// ".csv" → CSV, ".json" → JSON, anything else → table.
func Write(w io.Writer, filename string, certs []client.Cert) error {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".csv":
		return writeCSV(w, certs)
	case ".json":
		return writeJSON(w, certs)
	default:
		return writeTable(w, certs)
	}
}

// ToFile writes certs to the named file, creating it if needed.
// Format is inferred from the file extension.
func ToFile(filename string, certs []client.Cert) error {
	f, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("create %s: %w", filename, err)
	}
	defer f.Close()
	return Write(f, filename, certs)
}

// Table writes a formatted table to stdout.
func Table(certs []client.Cert) error {
	return writeTable(os.Stdout, certs)
}

func writeTable(w io.Writer, certs []client.Cert) error {
	if len(certs) == 0 {
		fmt.Fprintln(w, "No certificates found.")
		return nil
	}

	// Column widths.
	const (
		wSubject = 40
		wIssuer  = 28
		wExpiry  = 12
		wSource  = 10
		wStatus  = 10
		wPQC     = 14
		wCert    = 14
		wDevice  = 28
	)

	header := fmt.Sprintf("%-*s  %-*s  %-*s  %-*s  %-*s  %-*s  %-*s  %-*s",
		wSubject, "SUBJECT",
		wIssuer, "ISSUER",
		wExpiry, "EXPIRES",
		wSource, "SOURCE",
		wStatus, "STATUS",
		wPQC, "PQC KEX",
		wCert, "PQC CERT",
		wDevice, "SERVED BY",
	)
	fmt.Fprintln(w, header)
	fmt.Fprintln(w, strings.Repeat("─", len(header)))

	now := time.Now()
	for _, c := range certs {
		expiry := "unknown"
		status := "ok"
		if c.NotAfter != nil {
			expiry = c.NotAfter.Format("2006-01-02")
			days := int(time.Until(*c.NotAfter).Hours() / 24)
			switch {
			case days < 0:
				status = "EXPIRED"
			case days < 14:
				status = fmt.Sprintf("exp %dd", days)
			case days < 30:
				status = fmt.Sprintf("exp %dd", days)
			}
			_ = now
		}

		subject := truncate(c.Subject, wSubject)
		issuer := truncate(shortIssuer(c.Issuer), wIssuer)

		fmt.Fprintf(w, "%-*s  %-*s  %-*s  %-*s  %-*s  %-*s  %-*s  %-*s\n",
			wSubject, subject,
			wIssuer, issuer,
			wExpiry, expiry,
			wSource, c.Source,
			wStatus, status,
			wPQC, pqcReadiness(c),
			wCert, dash(c.PQCCert),
			wDevice, truncate(servedBy(c), wDevice),
		)
	}

	// Summary line.
	expired, expiring14, expiring30 := 0, 0, 0
	for _, c := range certs {
		if c.NotAfter == nil {
			continue
		}
		days := int(time.Until(*c.NotAfter).Hours() / 24)
		switch {
		case days < 0:
			expired++
		case days < 14:
			expiring14++
		case days < 30:
			expiring30++
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%d certificate(s) found", len(certs))
	if expired > 0 {
		fmt.Fprintf(w, "  •  %d expired", expired)
	}
	if expiring14 > 0 {
		fmt.Fprintf(w, "  •  %d expiring within 14 days", expiring14)
	} else if expiring30 > 0 {
		fmt.Fprintf(w, "  •  %d expiring within 30 days", expiring30)
	}
	fmt.Fprintln(w)
	if line := pqcSummary(certs); line != "" {
		fmt.Fprintln(w, line)
	}
	if line := pqcCertSummary(certs); line != "" {
		fmt.Fprintln(w, line)
	}
	return nil
}

// pqcLabels are the key exchange readiness levels in report order with their labels.
var pqcLabels = []struct{ key, label string }{
	{client.PQCActive, "hybrid ML-KEM on"},
	{client.PQCConfigChange, "config change needed"},
	{client.PQCUpgradeNeeded, "TLS library upgrade needed"},
	{client.PQCTLS13NoPQC, "TLS 1.3 without ML-KEM"},
	{client.PQCLegacy, "legacy (no TLS 1.3)"},
}

func pqcReadiness(c client.Cert) string {
	if c.PQC == nil {
		return "-"
	}
	return c.PQC.Readiness
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// pqcCertSummary counts certificates by signature readiness, e.g.
// "PQC certificates (4 cert(s)): 0 PQC-signed  •  4 re-issue needed (PQC-capable CA)".
func pqcCertSummary(certs []client.Cert) string {
	signed, reissue := 0, 0
	seen := map[string]bool{}
	for _, c := range certs {
		if c.PQCCert == "" || seen[c.Fingerprint] {
			continue
		}
		seen[c.Fingerprint] = true
		switch c.PQCCert {
		case client.PQCCertSigned:
			signed++
		case client.PQCCertReissue:
			reissue++
		}
	}
	if signed+reissue == 0 {
		return ""
	}
	return fmt.Sprintf("PQC certificate signature (%d cert(s)): %d PQC-signed  •  %d re-issue needed (PQC-capable CA)",
		signed+reissue, signed, reissue)
}

// pqcSummary counts endpoints (not certs) by key exchange readiness, e.g.
// "PQC key exchange (3 endpoint(s)): 1 hybrid ML-KEM on  •  2 legacy (no TLS 1.3)".
func pqcSummary(certs []client.Cert) string {
	counts := map[string]int{}
	seen := map[string]bool{}
	total := 0
	for _, c := range certs {
		if c.PQC == nil || c.Source != "tls_scan" || seen[c.SourceDetail] {
			continue
		}
		seen[c.SourceDetail] = true
		counts[c.PQC.Readiness]++
		total++
	}
	if total == 0 {
		return ""
	}
	var parts []string
	for _, l := range pqcLabels {
		if n := counts[l.key]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, l.label))
		}
	}
	return fmt.Sprintf("PQC key exchange (%d endpoint(s)): %s", total, strings.Join(parts, "  •  "))
}

func writeCSV(w io.Writer, certs []client.Cert) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"Subject", "SANs", "Issuer", "Serial",
		"Not Before", "Not After", "Days Until Expiry",
		"Source", "Source Detail", "Seen Deployed", "EKU", "Fingerprint",
		"PQC Key Exchange Readiness", "TLS Version", "Key Exchange", "PQC Hybrid Groups",
		"PQC Certificate Readiness", "Signature Algorithm", "Key Algorithm", "ML-DSA",
		"Served By", "Served By Confidence", "Served By Category", "Backend", "Served By Evidence",
	})
	now := time.Now()
	for _, c := range certs {
		notBefore, notAfter, daysLeft := "", "", ""
		if c.NotBefore != nil {
			notBefore = c.NotBefore.Format(time.RFC3339)
		}
		if c.NotAfter != nil {
			notAfter = c.NotAfter.Format(time.RFC3339)
			daysLeft = fmt.Sprintf("%d", int(c.NotAfter.Sub(now).Hours()/24))
		}
		deployed := "false"
		if c.SeenDeployed {
			deployed = "true"
		}
		_ = cw.Write([]string{
			c.Subject, c.SANs, c.Issuer, c.Serial,
			notBefore, notAfter, daysLeft,
			c.Source, c.SourceDetail, deployed,
			strings.Join(c.EKU, ";"), c.Fingerprint,
			pqcCol(c, func(p *client.PQCInfo) string { return p.Readiness }),
			pqcCol(c, func(p *client.PQCInfo) string { return p.TLSVersion }),
			pqcCol(c, func(p *client.PQCInfo) string { return p.KeyExchange }),
			pqcCol(c, func(p *client.PQCInfo) string { return strings.Join(p.HybridGroups, ";") }),
			c.PQCCert, c.SignatureAlgorithm, c.KeyAlgorithm,
			pqcCol(c, func(p *client.PQCInfo) string { return p.MLDSA }),
			servedBy(c),
			deviceCol(c, func(d *fingerprint.Device) string { return d.Confidence }),
			deviceCol(c, func(d *fingerprint.Device) string { return d.Category }),
			deviceCol(c, func(d *fingerprint.Device) string { return d.Backend }),
			deviceCol(c, func(d *fingerprint.Device) string { return strings.Join(d.Evidence, "; ") }),
		})
	}
	cw.Flush()
	return cw.Error()
}

func writeJSON(w io.Writer, certs []client.Cert) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"count":        len(certs),
		"certificates": certs,
	})
}

func pqcCol(c client.Cert, f func(*client.PQCInfo) string) string {
	if c.PQC == nil {
		return ""
	}
	return f(c.PQC)
}

func servedBy(c client.Cert) string {
	return deviceCol(c, func(d *fingerprint.Device) string { return d.Label })
}

func deviceCol(c client.Cert, f func(*fingerprint.Device) string) string {
	if c.Device == nil {
		return ""
	}
	return f(c.Device)
}

func shortIssuer(issuer string) string {
	// Strip common verbose prefixes so the table stays readable.
	for _, prefix := range []string{
		"Let's Encrypt ", "DigiCert ", "Sectigo ", "GlobalSign ",
		"Amazon ", "Google Trust Services ", "ZeroSSL ",
	} {
		if strings.HasPrefix(issuer, prefix) {
			return issuer
		}
	}
	return issuer
}

// truncate shortens s to at most n characters (runes, not bytes, so a
// subject like "Zürich" is never cut in the middle of a character).
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
