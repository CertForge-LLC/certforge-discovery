// Package fingerprint works out what is answering on a TLS endpoint: the
// vendor, product and version, how sure we are, and the evidence for it.
//
// It is shared by the certforge-discovery agent and by CertGov's own public
// scan, so both give an endpoint the same label. The signatures live in
// signatures.go and the published CDN address ranges in ipranges.txt.
package fingerprint

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Categories, outermost first: when several products leave traces on one
// endpoint, the one nearest the client is the one terminating TLS.
const (
	CategoryCDN       = "cdn"
	CategoryLB        = "load_balancer"
	CategoryFirewall  = "firewall_vpn"
	CategoryHosting   = "hosting" // a hosted platform that runs TLS for its customers
	CategoryAppliance = "appliance"
	CategoryProxy     = "proxy" // reverse proxy, API gateway or ingress
	CategoryWeb       = "web_server"
	CategoryApp       = "app_server"
	CategoryOther     = "other"
)

var categoryRank = map[string]int{
	CategoryCDN: 0, CategoryLB: 1, CategoryFirewall: 1, CategoryHosting: 1, CategoryAppliance: 2,
	CategoryProxy: 3, CategoryWeb: 4, CategoryApp: 5, CategoryOther: 6,
}

// Confidence levels.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Unknown is the label of an endpoint nothing identified, and the backend of a
// front door that hides what is behind it.
const Unknown = "Unknown"

// Device is what an endpoint was identified as. It is also the wire format the
// discovery agent sends to CertGov.
type Device struct {
	Label      string `json:"label"`             // "F5 BIG-IP", "nginx 1.24.0", "Unknown"
	Vendor     string `json:"vendor,omitempty"`  // "F5"
	Product    string `json:"product,omitempty"` // "F5 BIG-IP"; empty when unknown
	Version    string `json:"version,omitempty"`
	Category   string `json:"category,omitempty"`   // one of the Category constants
	Confidence string `json:"confidence,omitempty"` // high | medium | low; empty when unknown

	// Backend is set for CDNs, load balancers and proxies: the product seen
	// behind them, or "Unknown" when only the front door shows.
	Backend  string   `json:"backend,omitempty"`
	Evidence []string `json:"evidence,omitempty"`

	JARM        string   `json:"jarm,omitempty"`         // TLS server fingerprint
	FaviconHash string   `json:"favicon_hash,omitempty"` // Shodan-style
	Process     *Process `json:"process,omitempty"`      // agent on the same host only
}

// Process is the program that owns the listening port, seen by an agent on the
// same host.
type Process struct {
	Name           string `json:"name"`
	Path           string `json:"path,omitempty"`
	Version        string `json:"version,omitempty"`
	Product        string `json:"product,omitempty"`     // what it runs when the name doesn't say, e.g. "tomcat" for java
	TLSLibrary     string `json:"tls_library,omitempty"` // openssl | boringssl | libressl | gnutls | nss | wolfssl | go | schannel | jsse | securetransport
	TLSLibraryVer  string `json:"tls_library_version,omitempty"`
	TLSLibraryPath string `json:"tls_library_path,omitempty"`
	MLKEM          bool   `json:"ml_kem,omitempty"` // that library has ML-KEM key exchange
	Container      bool   `json:"container,omitempty"`
}

// Signals are the raw observations about one endpoint.
type Signals struct {
	CNAMEs      []string // the host's CNAME chain
	IP          net.IP   // the address that answered
	CertSubject string
	CertIssuer  string
	Headers     http.Header
	Cookies     []string // names only
	Location    string   // where / redirects to
	Title       string
	Favicon     *int32
	JARM        string
	Process     *Process
}

// Strength is how much one matching rule says on its own.
type Strength int

const (
	Hint   Strength = iota // consistent with the product; never more than low, however many there are
	Likely                 // medium alone; two different signals together are high
	Proof                  // identifies the product by itself
)

// Rule matches one signal.
type Rule struct {
	// On names the signal: "header:<Name>", "cookie", "title", "location",
	// "favicon", "cert.subject", "cert.issuer", "cname", "ip", "jarm", "process".
	On string
	// Match is a case-insensitive regular expression; "" means present. Its
	// first group, if any, is the version. For "ip" it is a set in
	// ipranges.txt, and for "favicon" and "jarm" a space-separated list.
	Match    string
	Strength Strength

	re *regexp.Regexp
}

// Signature describes one product.
type Signature struct {
	Vendor   string
	Product  string // full display name, also the key guidance is looked up by
	Category string
	Rules    []Rule
}

func init() {
	for i := range Signatures {
		for j := range Signatures[i].Rules {
			r := &Signatures[i].Rules[j]
			switch r.On {
			case "ip", "favicon", "jarm":
			default:
				r.re = regexp.MustCompile("(?i)" + r.Match)
			}
		}
	}
}

// match is one product's evidence on an endpoint.
type match struct {
	sig      *Signature
	version  string
	evidence []string
	proof    bool
	likely   map[string]bool // distinct signals of strength Likely
	edge     bool            // DNS or the address itself points at it
	process  bool
}

func (m *match) confidence() string {
	switch {
	case m.proof || len(m.likely) > 1:
		return High
	case len(m.likely) == 1:
		return Medium
	}
	return Low
}

// Identify combines signals into a single label.
func Identify(s Signals) Device {
	var ms []*match
	for i := range Signatures {
		if m := Signatures[i].match(s); m != nil {
			ms = append(ms, m)
		}
	}
	confRank := map[string]int{High: 2, Medium: 1, Low: 0}
	sort.SliceStable(ms, func(i, j int) bool {
		a, b := ms[i], ms[j]
		if a.process != b.process {
			return a.process // it owns the port, so it is what answers
		}
		ca, cb := confRank[a.confidence()], confRank[b.confidence()]
		if (ca > 0) != (cb > 0) {
			return ca > 0
		}
		if ra, rb := categoryRank[a.sig.Category], categoryRank[b.sig.Category]; ra != rb {
			return ra < rb
		}
		if a.edge != b.edge {
			return a.edge // one CDN in front of another: DNS says which is outside
		}
		if ca != cb {
			return ca > cb
		}
		return len(a.evidence) > len(b.evidence)
	})

	d := Device{Label: Unknown, JARM: s.JARM, Process: s.Process}
	if s.Favicon != nil {
		d.FaviconHash = strconv.Itoa(int(*s.Favicon))
	}
	if len(ms) == 0 {
		unmatched(&d, s)
		return d
	}
	best := ms[0]
	d.Vendor, d.Product, d.Category = best.sig.Vendor, best.sig.Product, best.sig.Category
	d.Version, d.Confidence, d.Evidence = best.version, best.confidence(), best.evidence
	if best.process && s.Process.Version != "" {
		d.Version = s.Process.Version
	}
	d.Label = label(d.Product, d.Version)

	switch d.Category {
	case CategoryCDN, CategoryLB, CategoryProxy:
		d.Backend = Unknown
		for _, m := range ms[1:] {
			// Only a product whose own marks came through; a hint is a guess.
			if partOf[m.sig.Product] == d.Product {
				continue
			}
			if m.confidence() != Low && categoryRank[m.sig.Category] > categoryRank[d.Category] {
				d.Backend = label(m.sig.Product, m.version)
				d.Evidence = append(d.Evidence, "Behind it: "+strings.Join(m.evidence, "; "))
				break
			}
		}
	}
	return d
}

func label(product, version string) string {
	if version == "" {
		return product
	}
	return product + " " + version
}

// reServerToken reads a product name out of a Server header. Some servers put
// their own hostname there; a dot in the name, or AWS's ip-10-0-0-1, is not a product.
var (
	reServerToken = regexp.MustCompile(`^([A-Za-z][\w+-]{1,30})(?:/(\d[\w.-]{0,20}))?(?:$|[\s(;,])`)
	reHostToken   = regexp.MustCompile(`(?i)^ip(-\d+){4}`)
)

// unmatched names an endpoint by what it says about itself when no signature
// matches: its process, or its Server header.
func unmatched(d *Device, s Signals) {
	if p := s.Process; p != nil && p.Name != "" {
		d.Product, d.Version, d.Category, d.Confidence = p.Name, p.Version, CategoryOther, Medium
		d.Label = label(d.Product, d.Version)
		d.Evidence = []string{processEvidence(p)}
		return
	}
	if v := s.Headers.Get("Server"); v != "" {
		if m := reServerToken.FindStringSubmatch(v); m != nil && !reHostToken.MatchString(v) {
			d.Product, d.Version, d.Category, d.Confidence = m[1], m[2], CategoryOther, Low
			d.Label = label(d.Product, d.Version)
			d.Evidence = []string{"Server header: " + clip(v)}
		}
	}
}

func (sig *Signature) match(s Signals) *match {
	m := &match{sig: sig, likely: map[string]bool{}}
	for i := range sig.Rules {
		r := &sig.Rules[i]
		ev, version, ok := r.test(s)
		if !ok {
			continue
		}
		strength := r.Strength
		if r.On == "jarm" {
			// Unrelated servers on the same TLS stack share a JARM.
			strength = Hint
		}
		switch strength {
		case Proof:
			m.proof = true
		case Likely:
			m.likely[r.On] = true
		}
		if r.On == "cname" || r.On == "ip" {
			m.edge = true
		}
		if r.On == "process" {
			m.process = true
		}
		if m.version == "" {
			m.version = version
		}
		dup := false
		for _, e := range m.evidence {
			dup = dup || e == ev
		}
		if !dup {
			m.evidence = append(m.evidence, ev)
		}
	}
	if len(m.evidence) == 0 {
		return nil
	}
	return m
}

// test checks one rule and returns the evidence text and any version.
func (r *Rule) test(s Signals) (evidence, version string, ok bool) {
	try := func(v string) bool {
		g := r.re.FindStringSubmatch(v)
		if g == nil {
			return false
		}
		if len(g) > 1 && g[1] != "" && g[1][0] >= '0' && g[1][0] <= '9' {
			version = strings.Trim(g[1], ". ")
		}
		return true
	}
	if name, isHeader := strings.CutPrefix(r.On, "header:"); isHeader {
		for _, v := range s.Headers.Values(name) {
			if try(v) {
				if r.Match == "" { // the value (a request ID, say) adds nothing
					return name + " header", "", true
				}
				if len(v) > 60 { // long values are mostly request IDs and timings
					v = r.re.FindString(v)
				}
				return name + " header: " + clip(v), version, true
			}
		}
		return "", "", false
	}
	switch r.On {
	case "cookie":
		for _, c := range s.Cookies {
			if try(c) {
				return "Cookie name: " + clip(c), version, true
			}
		}
	case "cname":
		for _, c := range s.CNAMEs {
			if try(strings.TrimSuffix(c, ".")) {
				return "DNS alias: " + clip(strings.TrimSuffix(c, ".")), version, true
			}
		}
	case "title":
		if s.Title != "" && try(s.Title) {
			return "Page title: " + clip(s.Title), version, true
		}
	case "location":
		if s.Location != "" && try(s.Location) {
			return "Redirects to " + clip(s.Location), version, true
		}
	case "cert.subject":
		if s.CertSubject != "" && try(s.CertSubject) {
			return "Certificate subject: " + clip(s.CertSubject), version, true
		}
	case "cert.issuer":
		if s.CertIssuer != "" && try(s.CertIssuer) {
			return "Certificate issuer: " + clip(s.CertIssuer), version, true
		}
	case "favicon":
		if s.Favicon != nil && hasWord(r.Match, strconv.Itoa(int(*s.Favicon))) {
			return fmt.Sprintf("Favicon hash %d", *s.Favicon), "", true
		}
	case "jarm":
		if s.JARM != "" && hasWord(r.Match, s.JARM) {
			return "TLS fingerprint (JARM) fits, a weak hint", "", true
		}
	case "ip":
		if s.IP != nil && InRange(r.Match, s.IP) {
			return s.IP.String() + " is in its published address ranges", "", true
		}
	case "process":
		if p := s.Process; p != nil && (try(p.Name) || (p.Product != "" && try(p.Product))) {
			return processEvidence(p), "", true
		}
	}
	return "", "", false
}

func processEvidence(p *Process) string {
	e := "Process on the port: " + clip(p.Name)
	if p.Version != "" {
		e += " " + clip(p.Version)
	}
	if p.Container {
		e += " (in a container)"
	}
	return e
}

func hasWord(list, w string) bool {
	for _, f := range strings.Fields(list) {
		if f == w {
			return true
		}
	}
	return false
}

// clip bounds text taken from the endpoint and drops control characters.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 100 {
		return string(r[:99]) + "…"
	}
	return s
}
