package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

func sample() []client.Cert {
	at := func(d time.Duration) *time.Time { x := time.Now().Add(d); return &x }
	return []client.Cert{
		{Fingerprint: "F1", Subject: "CN=expired.example", Issuer: "R3", Source: "tls_scan", SourceDetail: "10.0.0.1:443",
			NotAfter: at(-48 * time.Hour), PQC: &client.PQCInfo{Readiness: client.PQCLegacy, TLSVersion: "1.2", HybridGroups: []string{"a", "b"}},
			PQCCert: client.PQCCertReissue, Device: &fingerprint.Device{Label: "F5 BIG-IP", Confidence: "high", Category: "load_balancer", Evidence: []string{"cookie", "jarm"}}},
		{Fingerprint: "F2", Subject: "CN=soon.example", Source: "tls_scan", SourceDetail: "10.0.0.2:443",
			NotAfter: at(5 * 24 * time.Hour), PQC: &client.PQCInfo{Readiness: client.PQCActive}, PQCCert: client.PQCCertReissue},
		// Same endpoint as F2: counted once for key exchange.
		{Fingerprint: "F3", Subject: "CN=soon2.example", Source: "tls_scan", SourceDetail: "10.0.0.2:443",
			NotAfter: at(5 * 24 * time.Hour), PQC: &client.PQCInfo{Readiness: client.PQCActive}},
		{Fingerprint: "F4", Subject: "CN=Zürich-Gerätezertifikat-für-die-Niederlassung-Nord", Source: "local", EKU: []string{"serverAuth", "clientAuth"}, SeenDeployed: true},
	}
}

func TestTable(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "", sample()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"SUBJECT", "EXPIRED", "exp 4d", "F5 BIG-IP", "4 certificate(s) found", "1 expired", "2 expiring within 14 days",
		"PQC key exchange (2 endpoint(s)): 1 hybrid ML-KEM on  •  1 legacy (no TLS 1.3)",
		"PQC certificate signature (2 cert(s)): 0 PQC-signed  •  2 re-issue needed"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
	if !utf8.ValidString(out) {
		t.Error("table cut a multi-byte character in half")
	}
	b.Reset()
	_ = Write(&b, "x.txt", nil)
	if strings.TrimSpace(b.String()) != "No certificates found." {
		t.Errorf("empty table: %q", b.String())
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("%q", got)
	}
	if got := truncate("abcdefghij", 5); got != "abcd…" {
		t.Errorf("%q", got)
	}
	got := truncate("ääääääää", 4)
	if got != "äää…" || !utf8.ValidString(got) {
		t.Errorf("multi-byte: %q", got)
	}
}

func TestCSV(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "report.CSV", sample()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 || len(rows[0]) != 25 {
		t.Fatalf("rows=%d cols=%d", len(rows), len(rows[0]))
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	r := rows[1]
	if r[col["PQC Key Exchange Readiness"]] != client.PQCLegacy || r[col["PQC Hybrid Groups"]] != "a;b" ||
		r[col["Served By"]] != "F5 BIG-IP" || r[col["Served By Evidence"]] != "cookie; jarm" || r[col["Days Until Expiry"]] != "-2" {
		t.Errorf("row 1: %v", r)
	}
	r = rows[4]
	if r[col["EKU"]] != "serverAuth;clientAuth" || r[col["Seen Deployed"]] != "true" || r[col["Not After"]] != "" || r[col["Served By"]] != "" {
		t.Errorf("row 4: %v", r)
	}
}

func TestJSONAndToFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.json")
	if err := ToFile(p, sample()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	var doc struct {
		Count        int
		GeneratedAt  string `json:"generated_at"`
		Certificates []client.Cert
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Count != 4 || len(doc.Certificates) != 4 || doc.GeneratedAt == "" || doc.Certificates[0].Device == nil {
		t.Errorf("json: %+v", doc)
	}
	if err := ToFile(filepath.Join(t.TempDir(), "no", "such", "dir.csv"), nil); err == nil {
		t.Error("unwritable path accepted")
	}
}
