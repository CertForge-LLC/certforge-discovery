package fingerprint

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Target is an endpoint that has just completed a TLS handshake.
type Target struct {
	Host string            // server name to ask for; an IP when there is no name
	Port string            // "443"
	Addr string            // ip:port that answered; every probe goes back to it
	Cert *x509.Certificate // the leaf it served
	Proc *Process          // the process on the port, when we run on that host
}

// DefaultHTTPProbe is whether the HTTP probe runs when nobody chose. CertGov's
// per-organization setting falls back to it too.
const DefaultHTTPProbe = true

// Options controls which probes run.
type Options struct {
	HTTP      bool          // HEAD /, and only if that is not enough GET / and the favicon
	JARM      bool          // ten extra TLS handshakes
	UserAgent string        // sent with every request
	Timeout   time.Duration // per request or handshake; 4s when zero
}

// UserAgent is how CertGov introduces itself to the servers it looks at.
func UserAgent(version string) string {
	version = strings.TrimPrefix(version, "v")
	if version == "" {
		version = "dev"
	}
	return "CertGov-Discovery/" + version + " (+https://certgov.app)"
}

const (
	maxPage    = 256 << 10
	maxFavicon = 256 << 10
)

// Probe identifies what is answering on t.
func Probe(ctx context.Context, t Target, o Options) Device {
	if o.Timeout == 0 {
		o.Timeout = 4 * time.Second
	}
	s := Signals{Process: t.Proc}
	if h, _, err := net.SplitHostPort(t.Addr); err == nil {
		s.IP = net.ParseIP(h)
	}
	if t.Cert != nil {
		s.CertSubject, s.CertIssuer = t.Cert.Subject.String(), t.Cert.Issuer.String()
	}
	if net.ParseIP(t.Host) == nil {
		dctx, cancel := context.WithTimeout(ctx, o.Timeout)
		s.CNAMEs = cnameChain(dctx, t.Host)
		cancel()
	}
	if o.HTTP {
		probeHTTP(ctx, t, o, &s)
	}
	if o.JARM {
		s.JARM = JARM(ctx, t.Host, t.Addr, o.Timeout)
	}
	return Identify(s)
}

// probeHTTP sends one HEAD. If the headers don't settle what the endpoint is,
// it reads the page title and the favicon too. Nothing else is requested, and
// redirects are followed once and only on the same host.
func probeHTTP(ctx context.Context, t Target, o Options, s *Signals) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", t.Addr) // never anywhere else
		},
		TLSClientConfig: &tls.Config{ //nolint:gosec
			InsecureSkipVerify: true, // we look at whatever is there, trusted or not
			ServerName:         t.Host,
		},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{
		Transport:     tr,
		Timeout:       o.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if t.Port != "" && t.Port != "443" {
		host += ":" + t.Port
	}
	u := &url.URL{Scheme: "https", Host: host, Path: "/"}

	do := func(method string, u *url.URL, max int64) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", o.UserAgent)
		req.Header.Set("Accept", "*/*")
		resp, err := c.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		var body []byte
		if max > 0 {
			body, _ = io.ReadAll(io.LimitReader(resp.Body, max))
		}
		return resp, body, nil
	}
	// next is where a redirect leads, when that is on the same host.
	next := func(resp *http.Response) *url.URL {
		loc, err := resp.Location()
		if err != nil || loc.Scheme != "https" || !strings.EqualFold(loc.Host, host) {
			return nil
		}
		return loc
	}

	resp, _, err := do(http.MethodHead, u, 0)
	if err == nil {
		s.addResponse(resp)
		if Identify(*s).settled() {
			return
		}
		if n := next(resp); n != nil {
			u = n
		}
	}
	resp, body, err := do(http.MethodGet, u, maxPage)
	if err != nil {
		return
	}
	s.addResponse(resp)
	if n := next(resp); n != nil && n.String() != u.String() {
		u = n
		if resp, body, err = do(http.MethodGet, u, maxPage); err != nil {
			return
		}
		s.addResponse(resp)
	}
	s.Title = pageTitle(body)
	if loc := scriptRedirect(body); loc != "" && s.Location == "" {
		s.Location = loc
	}
	if Identify(*s).settled() {
		return
	}
	icon := u.ResolveReference(&url.URL{Path: "/favicon.ico"})
	if href := iconHref(body); href != "" {
		if h, err := u.Parse(href); err == nil && h.Scheme == "https" && strings.EqualFold(h.Host, host) {
			icon = h
		}
	}
	if resp, body, err = do(http.MethodGet, icon, maxFavicon); err != nil || resp.StatusCode != http.StatusOK || len(body) == 0 {
		return
	}
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "text/html") ||
		(body[0] == '<' && !bytes.Contains(body, []byte("<svg"))) {
		return // a catch-all page, not an icon
	}
	h := FaviconHash(body)
	s.Favicon = &h
}

// settled is true when a page title or favicon could not change the answer.
func (d Device) settled() bool {
	return d.Confidence == High && categoryRank[d.Category] < categoryRank[CategoryProxy]
}

// addResponse adds a response's headers and cookie names.
func (s *Signals) addResponse(r *http.Response) {
	if s.Headers == nil {
		s.Headers = http.Header{}
	}
	for k, vs := range r.Header {
		if k == "Set-Cookie" {
			continue
		}
		for _, v := range vs {
			if !hasValue(s.Headers.Values(k), v) && len(s.Headers.Values(k)) < 5 {
				s.Headers.Add(k, v)
			}
		}
	}
	for _, c := range r.Cookies() {
		if !hasValue(s.Cookies, c.Name) {
			s.Cookies = append(s.Cookies, c.Name)
		}
	}
	if loc := r.Header.Get("Location"); loc != "" {
		if i := strings.IndexAny(loc, "?#"); i >= 0 {
			loc = loc[:i] // the query can hold session tokens
		}
		// Keep the appliance's login path if a second redirect follows.
		if s.Location == "" {
			s.Location = loc
		} else if !strings.Contains(s.Location, loc) {
			s.Location += " " + loc
		}
	}
}

func hasValue(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

var (
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reLink   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	reIcon   = regexp.MustCompile(`(?i)\brel\s*=\s*["']?(?:shortcut )?icon\b`)
	reHref   = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reScript = regexp.MustCompile(`(?i)(?:top|window|self|document)?\.?location(?:\.href|\.replace\()?\s*=?\s*\(?["'](/[^"'?#]+)`)
)

func pageTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return clip(html.UnescapeString(string(m[1])))
}

// scriptRedirect finds a path the page sends the browser to with JavaScript,
// as FortiGate and Cisco ASA do from /.
func scriptRedirect(body []byte) string {
	if len(body) > 4096 {
		return "" // a real page, not a redirect stub
	}
	if m := reScript.FindSubmatch(body); m != nil {
		return string(m[1])
	}
	return ""
}

func iconHref(body []byte) string {
	for _, l := range reLink.FindAll(body, 50) {
		if !reIcon.Match(l) {
			continue
		}
		if m := reHref.FindSubmatch(l); m != nil {
			return html.UnescapeString(string(m[1]) + string(m[2]) + string(m[3]))
		}
	}
	return ""
}
