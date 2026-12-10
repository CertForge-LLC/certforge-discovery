package fingerprint

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type recorder struct {
	mu   sync.Mutex
	reqs []string
	ua   string
}

func (r *recorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reqs...)
}

func serve(t *testing.T, h http.HandlerFunc) (Target, *recorder) {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, r.Method+" "+r.URL.RequestURI())
		rec.ua = r.UserAgent()
		rec.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	return Target{Host: "127.0.0.1", Port: port, Addr: addr, Cert: srv.Certificate()}, rec
}

func TestProbeStopsAfterHeadWhenHeadersSettleIt(t *testing.T) {
	tg, rec := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("CF-RAY", "1-DEN") })
	d := Probe(context.Background(), tg, Options{HTTP: true, UserAgent: UserAgent("v1.2.3")})
	if d.Product != "Cloudflare CDN" || d.Backend != Unknown {
		t.Errorf("got %+v", d)
	}
	if got := rec.list(); !reflect.DeepEqual(got, []string{"HEAD /"}) {
		t.Errorf("requests = %v, want one HEAD", got)
	}
	if rec.ua != "CertGov-Discovery/1.2.3 (+https://certgov.app)" {
		t.Errorf("User-Agent = %q", rec.ua)
	}
}

func TestProbeReadsTitleAndFavicon(t *testing.T) {
	icon := []byte("not really an icon")
	tg, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Server", "nginx/1.24.0")
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "secret-value"})
			_, _ = w.Write([]byte(`<html><head><title> Welcome to nginx&#33; </title><link rel="icon" href="/img/i.png"></head>`))
		case "/img/i.png":
			_, _ = w.Write(icon)
		}
	})
	d := Probe(context.Background(), tg, Options{HTTP: true})
	if d.Label != "nginx 1.24.0" || d.Confidence != High {
		t.Errorf("got %+v", d)
	}
	if d.FaviconHash == "" {
		t.Error("no favicon hash")
	}
	if got := rec.list(); !reflect.DeepEqual(got, []string{"HEAD /", "GET /", "GET /img/i.png"}) {
		t.Errorf("requests = %v", got)
	}
	if strings.Contains(strings.Join(d.Evidence, " "), "secret-value") {
		t.Error("a cookie value got into the evidence")
	}
}

func TestProbeHTTPOff(t *testing.T) {
	tg, rec := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("CF-RAY", "1") })
	d := Probe(context.Background(), tg, Options{})
	if d.Label != Unknown || len(rec.list()) != 0 {
		t.Errorf("label %q, requests %v; want Unknown and none", d.Label, rec.list())
	}
}

func TestProbeRedirects(t *testing.T) {
	// Same host: followed once, and the path alone identifies the appliance.
	tg, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/remote/login?token=abc", http.StatusFound)
		}
	})
	d := Probe(context.Background(), tg, Options{HTTP: true})
	if d.Product != "FortiGate" || len(rec.list()) != 1 || strings.Contains(strings.Join(d.Evidence, " "), "abc") {
		t.Errorf("got %+v after %v", d, rec.list())
	}
	// Another host: never contacted.
	other, otherRec := serve(t, func(http.ResponseWriter, *http.Request) {})
	tg, _ = serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+other.Addr+"/x", http.StatusFound)
	})
	Probe(context.Background(), tg, Options{HTTP: true})
	if len(otherRec.list()) != 0 {
		t.Errorf("followed a redirect to another host: %v", otherRec.list())
	}
	// JavaScript redirect stub, as FortiGate serves from /.
	tg, _ = serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><script>top.location="/remote/login?lang=en";</script></html>`))
	})
	if d := Probe(context.Background(), tg, Options{HTTP: true}); d.Product != "FortiGate" {
		t.Errorf("script redirect: got %+v", d)
	}
}

func TestProbeNotHTTP(t *testing.T) {
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	defer cert.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 mail ESMTP\r\n"))
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := Probe(context.Background(), Target{Host: "127.0.0.1", Port: port, Addr: ln.Addr().String(), Cert: cert.Certificate()}, Options{HTTP: true, Timeout: time.Second})
	if d.Label != Unknown {
		t.Errorf("got %+v", d)
	}
}

// Go's own TLS server parses each JARM hello, so what it saw can be compared
// with what the reference implementation sends.
func TestJARMHellos(t *testing.T) {
	var mu sync.Mutex
	var seen []*tls.ClientHelloInfo
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		seen = append(seen, h)
		mu.Unlock()
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	a := JARM(context.Background(), "jarm.test", addr, 2*time.Second)
	if len(a) != 62 {
		t.Fatalf("JARM = %q", a)
	}
	if b := JARM(context.Background(), "jarm.test", addr, 2*time.Second); b != a {
		t.Errorf("not stable: %s then %s", a, b)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 20 {
		t.Fatalf("server parsed %d hellos, want 20", len(seen))
	}
	greased := func(v uint16) bool { return v&0x0f0f == 0x0a0a }
	first := func(h *tls.ClientHelloInfo) uint16 {
		for _, c := range h.CipherSuites {
			if !greased(c) {
				return c
			}
		}
		return 0
	}
	for i, want := range []struct {
		cipher uint16
		n      int
		alpn   string
		grease bool
	}{
		{0x0016, 69, "hq", false}, {0x0005, 69, "http/0.9", false}, {0xc012, 35, "http/0.9", false},
		{0xc013, 34, "http/0.9", false}, {0xc012, 69, "hq", true}, {0x0016, 69, "http/0.9", false},
		{0x0016, 69, "hq", false}, {0x0005, 69, "http/0.9", false}, {0x0016, 64, "http/0.9", false}, {0xc012, 69, "hq", true},
	} {
		h := seen[i]
		n := len(h.CipherSuites)
		if want.grease {
			n--
		}
		if h.ServerName != "jarm.test" || n != want.n || first(h) != want.cipher || h.SupportedProtos[0] != want.alpn || greased(h.CipherSuites[0]) != want.grease {
			t.Errorf("hello %d: sni %q, %d ciphers from %#04x, alpn %v, grease %v; want %+v", i, h.ServerName, n, first(h), h.SupportedProtos, greased(h.CipherSuites[0]), want)
		}
	}
}

func TestJARMParseAndHash(t *testing.T) {
	// TLS 1.2 ServerHello: cipher c02f, ALPN h2, extensions ff01 and 0010.
	ext := []byte{0xff, 1, 0, 1, 0, 0, 0x10, 0, 5, 0, 3, 2, 'h', '2'}
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0xc0, 0x2f, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{2, 0, 0, byte(len(body))}, body...)
	rec := append([]byte{22, 3, 3, 0, byte(len(hs))}, hs...)
	if got := jarmParse(rec); got != "c02f|0303|h2|ff01-0010" {
		t.Errorf("parse = %q", got)
	}
	if got := jarmParse([]byte{21, 3, 3, 0, 2, 2, 40}); got != "|||" {
		t.Errorf("alert = %q", got)
	}
	raw := make([]string, 10)
	for i := range raw {
		raw[i] = "|||"
	}
	raw[0] = "c02f|0303|h2|ff01-0010"
	raw[6] = "1301|0303||0033-002b"
	h := jarmHash(raw)
	if !strings.HasPrefix(h, "29d"+strings.Repeat("000", 5)+"41d"+strings.Repeat("000", 3)) || len(h) != 62 {
		t.Errorf("hash = %s", h)
	}
}

func TestReorder(t *testing.T) {
	odd, even := []int{1, 2, 3, 4, 5}, []int{1, 2, 3, 4}
	for _, c := range []struct {
		in, want []int
		order    string
	}{
		{odd, []int{5, 4, 3, 2, 1}, "reverse"}, {odd, []int{4, 5}, "bottom"}, {odd, []int{3, 2, 1}, "top"}, {odd, []int{3, 4, 2, 5, 1}, "middle"},
		{even, []int{3, 4}, "bottom"}, {even, []int{2, 1}, "top"}, {even, []int{3, 2, 4, 1}, "middle"},
	} {
		if got := reorder(c.in, c.order); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %v = %v, want %v", c.order, c.in, got, c.want)
		}
	}
}

func TestReadCNAMEs(t *testing.T) {
	name := dnsmessage.MustNewName
	m := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: name("WWW.example.com."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: name("www.example.com.edgekey.net.")}},
			{Header: dnsmessage.ResourceHeader{Name: name("e1.a.akamaiedge.net."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}},
			{Header: dnsmessage.ResourceHeader{Name: name("www.example.com.edgekey.net."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: name("e1.a.akamaiedge.net.")}},
		},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	readCNAMEs(b, func(f, to string) { got[f] = to })
	want := map[string]string{"www.example.com": "www.example.com.edgekey.net", "www.example.com.edgekey.net": "e1.a.akamaiedge.net"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	readCNAMEs([]byte("junk"), func(string, string) { t.Error("parsed junk") })
}
