package fingerprint

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

func fav(n int32) *int32 { return &n }

func TestIdentify(t *testing.T) {
	for _, c := range []struct {
		name                         string
		s                            Signals
		label, category, conf, behnd string
	}{
		// Front doors, with nothing showing behind them.
		{"cloudflare headers", Signals{Headers: hdr("CF-RAY", "8c1-DEN", "Server", "cloudflare")}, "Cloudflare CDN", CategoryCDN, High, Unknown},
		{"cloudflare by address only", Signals{IP: net.ParseIP("104.16.1.1")}, "Cloudflare CDN", CategoryCDN, Medium, Unknown},
		{"cloudfront ipv4 in ipv6", Signals{IP: net.ParseIP("::ffff:13.32.0.1"), Headers: hdr("X-Amz-Cf-Id", "x")}, "Amazon CloudFront", CategoryCDN, High, Unknown},
		{"akamai by alias", Signals{CNAMEs: []string{"www.example.com.edgekey.net", "e1.a.akamaiedge.net."}}, "Akamai CDN", CategoryCDN, High, Unknown},
		{"akamai header", Signals{Headers: hdr("X-Akamai-Transformed", "9 - 0 pmb=mRUM")}, "Akamai CDN", CategoryCDN, High, Unknown},
		{"fastly is varnish itself", Signals{IP: net.ParseIP("151.101.1.57"), Headers: hdr("Via", "1.1 varnish", "X-Varnish", "1", "X-Served-By", "cache-den8260-DEN")}, "Fastly CDN", CategoryCDN, High, Unknown},
		{"front door", Signals{Headers: hdr("X-Azure-Ref", "2024")}, "Azure Front Door", CategoryCDN, High, Unknown},
		{"gcp lb", Signals{Headers: hdr("Via", "1.1 google")}, "Google Cloud Load Balancing", CategoryLB, High, Unknown},
		{"elb alias", Signals{CNAMEs: []string{"app-123.us-east-1.elb.amazonaws.com"}}, "AWS Elastic Load Balancing", CategoryLB, High, Unknown},
		{"elbv1 alias", Signals{CNAMEs: []string{"app-123.elb.us-east-1.amazonaws.com"}}, "AWS Elastic Load Balancing", CategoryLB, High, Unknown},

		// Front doors that let the backend's own marks through.
		{"alb with nginx", Signals{CNAMEs: []string{"a.us-east-1.elb.amazonaws.com"}, Headers: hdr("Server", "nginx/1.24.0")}, "AWS Elastic Load Balancing", CategoryLB, High, "nginx 1.24.0"},
		{"f5 with iis", Signals{Cookies: []string{"BIGipServerpool_web"}, Headers: hdr("Server", "Microsoft-IIS/10.0")}, "F5 BIG-IP", CategoryLB, High, "Microsoft IIS 10.0"},
		{"outer CDN wins by address", Signals{IP: net.ParseIP("104.16.1.1"), Headers: hdr("CF-RAY", "1", "X-Amz-Cf-Id", "1")}, "Cloudflare CDN", CategoryCDN, High, Unknown},

		// Appliances.
		{"f5 default cert", Signals{CertSubject: "CN=localhost.localdomain,OU=MyOrg,O=MyCompany,L=Seattle,ST=WA,C=US"}, "F5 BIG-IP", CategoryLB, Medium, Unknown},
		{"f5 login page", Signals{Title: "BIG-IP® - Redirect", Location: "/tmui/login.jsp"}, "F5 BIG-IP", CategoryLB, High, Unknown},
		{"f5 favicon", Signals{Favicon: fav(-335242539)}, "F5 BIG-IP", CategoryLB, Medium, Unknown},
		{"netscaler gateway", Signals{Location: "/vpn/index.html"}, "Citrix NetScaler ADC", CategoryLB, High, Unknown},
		{"netscaler cookie", Signals{Cookies: []string{"NSC_TMAS"}}, "Citrix NetScaler ADC", CategoryLB, High, Unknown},
		{"fortigate vpn", Signals{Location: "/remote/login"}, "FortiGate", CategoryFirewall, High, ""},
		{"fortigate self-signed", Signals{CertSubject: "CN=FGT60FTK20012345,OU=FortiGate,O=Fortinet", CertIssuer: "CN=FGT60FTK20012345,OU=FortiGate,O=Fortinet"}, "FortiGate", CategoryFirewall, High, ""},
		{"some fortinet cert", Signals{CertIssuer: "CN=support,OU=Certificate Authority,O=Fortinet"}, "FortiGate", CategoryFirewall, Low, ""},
		{"globalprotect", Signals{Title: "GlobalProtect Portal", Location: "/global-protect/login.esp"}, "Palo Alto PAN-OS", CategoryFirewall, High, ""},
		{"pan default cert", Signals{CertIssuer: "CN=localhost,OU=Support,O=Palo Alto Networks"}, "Palo Alto PAN-OS", CategoryFirewall, Medium, ""},
		{"asa", Signals{Location: "/+CSCOE+/logon.html", Cookies: []string{"webvpn"}}, "Cisco ASA / Secure Firewall", CategoryFirewall, High, ""},
		{"sophos", Signals{CertSubject: "CN=SophosApplianceCertificate_C1"}, "Sophos Firewall", CategoryFirewall, Medium, ""},
		{"ivanti", Signals{Location: "/dana-na/auth/url_default/welcome.cgi"}, "Ivanti Connect Secure", CategoryFirewall, High, ""},
		{"ilo", Signals{Headers: hdr("Server", "HPE-iLO-Server/2.78")}, "HPE iLO 2.78", CategoryAppliance, High, ""},

		// Servers.
		{"nginx header", Signals{Headers: hdr("Server", "nginx/1.24.0 (Ubuntu)")}, "nginx 1.24.0", CategoryWeb, Medium, ""},
		{"nginx, no version", Signals{Headers: hdr("Server", "nginx")}, "nginx", CategoryWeb, Medium, ""},
		{"iis two signs", Signals{Headers: hdr("Server", "Microsoft-IIS/10.0", "X-Powered-By", "ASP.NET")}, "Microsoft IIS 10.0", CategoryWeb, High, ""},
		{"apache", Signals{Headers: hdr("Server", "Apache/2.4.57 (Debian)")}, "Apache httpd 2.4.57", CategoryWeb, Medium, ""},
		{"tomcat is not httpd", Signals{Headers: hdr("Server", "Apache-Coyote/1.1")}, "Apache Tomcat", CategoryApp, Medium, ""},
		{"traffic server is not httpd", Signals{Headers: hdr("Server", "ATS/9.2.3")}, "Apache Traffic Server 9.2.3", CategoryProxy, Medium, Unknown},

		// The process on the port beats anything the response says.
		{"haproxy process", Signals{Process: &Process{Name: "haproxy", Version: "3.0.5"}, Headers: hdr("Server", "nginx/1.18.0", "Via", "1.1 google")}, "HAProxy 3.0.5", CategoryProxy, High, "nginx 1.18.0"},
		{"tomcat in java", Signals{Process: &Process{Name: "java", Product: "tomcat"}}, "Apache Tomcat", CategoryApp, High, ""},
		{"iis in http.sys", Signals{Process: &Process{Name: "http.sys", Product: "iis", Version: "10.0"}}, "Microsoft IIS 10.0", CategoryWeb, High, ""},
		{"bare http.sys", Signals{Process: &Process{Name: "http.sys"}}, "Windows HTTP.sys service", CategoryWeb, High, ""},
		{"unlisted process", Signals{Process: &Process{Name: "slapd", Version: "2.6"}}, "slapd 2.6", CategoryOther, Medium, ""},

		// Nothing known.
		{"unlisted server header", Signals{Headers: hdr("Server", "AcmeHTTP/2.1 beta")}, "AcmeHTTP 2.1", CategoryOther, Low, ""},
		{"hostname in the server header", Signals{Headers: hdr("Server", "ip-10-124-5-228.us-west-2.compute.internal")}, Unknown, "", "", ""},
		{"short hostname in the server header", Signals{Headers: hdr("Server", "ip-10-124-5-228")}, Unknown, "", "", ""},
		{"nothing", Signals{}, Unknown, "", "", ""},
	} {
		d := Identify(c.s)
		if d.Label != c.label || d.Category != c.category || d.Confidence != c.conf || d.Backend != c.behnd {
			t.Errorf("%s: got %q/%s/%s behind=%q, want %q/%s/%s behind=%q\n  evidence %q", c.name,
				d.Label, d.Category, d.Confidence, d.Backend, c.label, c.category, c.conf, c.behnd, d.Evidence)
		}
		if d.Label != Unknown && len(d.Evidence) == 0 {
			t.Errorf("%s: no evidence", c.name)
		}
	}
}

// A TLS fingerprint never gets a label past low, and never lifts another one.
func TestJARMIsOnlyAHint(t *testing.T) {
	d := Identify(Signals{JARM: jarmCloudflare})
	if d.Product != "Cloudflare CDN" || d.Confidence != Low {
		t.Errorf("JARM alone = %q %s, want Cloudflare CDN low", d.Label, d.Confidence)
	}
	d = Identify(Signals{JARM: jarmCloudflare, IP: net.ParseIP("104.16.1.1")})
	if d.Confidence != Medium {
		t.Errorf("JARM + address = %s, want medium (the address's own level)", d.Confidence)
	}
	d = Identify(Signals{JARM: jarmCloudflare, Headers: hdr("Server", "nginx/1.24.0")})
	if d.Product != "nginx" || d.Confidence != Medium {
		t.Errorf("JARM must not beat a real signal: %q %s", d.Label, d.Confidence)
	}
	for _, s := range Signatures {
		for _, r := range s.Rules {
			if r.On == "jarm" && r.Strength != Hint {
				t.Errorf("%s: JARM rule stronger than a hint", s.Product)
			}
		}
	}
}

func TestSignatureTable(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Signatures {
		if s.Vendor == "" || s.Product == "" || len(s.Rules) == 0 {
			t.Errorf("incomplete signature %+v", s)
		}
		if seen[s.Product] {
			t.Errorf("%s is listed twice", s.Product)
		}
		seen[s.Product] = true
		if _, ok := categoryRank[s.Category]; !ok {
			t.Errorf("%s: unknown category %q", s.Product, s.Category)
		}
		for _, r := range s.Rules {
			name, isHeader := strings.CutPrefix(r.On, "header:")
			switch {
			case isHeader && name != "":
			case r.On == "ip":
				if len(ipRanges[r.Match]) == 0 {
					t.Errorf("%s: no ranges called %q", s.Product, r.Match)
				}
			case r.On == "favicon" || r.On == "jarm":
				if r.Match == "" {
					t.Errorf("%s: empty %s rule", s.Product, r.On)
				}
			default:
				switch r.On {
				case "cookie", "title", "location", "cert.subject", "cert.issuer", "cname", "process":
					if r.Match == "" {
						t.Errorf("%s: a %s rule without a pattern matches everything", s.Product, r.On)
					}
				default:
					t.Errorf("%s: unknown signal %q", s.Product, r.On)
				}
			}
		}
	}
	for inner, outer := range partOf {
		if !seen[inner] || !seen[outer] {
			t.Errorf("partOf names an unlisted product: %s in %s", inner, outer)
		}
	}
}

func TestEvidenceIsBounded(t *testing.T) {
	d := Identify(Signals{Headers: hdr("Server", "nginx/1.24.0 "+strings.Repeat("x", 5000)), Title: "Welcome to nginx\x00\x1b[31m" + strings.Repeat("y", 5000)})
	for _, e := range d.Evidence {
		if len([]rune(e)) > 130 || strings.ContainsAny(e, "\x00\x1b") {
			t.Errorf("evidence not cleaned: %.200q", e)
		}
	}
}

func TestFaviconHash(t *testing.T) {
	for in, want := range map[string]uint32{ // published MurmurHash3 x86_32 vectors
		"": 0, "hello": 0x248bfa47, "hello, world": 0x149bbb7f, "The quick brown fox jumps over the lazy dog": 0x2e4ff723,
	} {
		if got := murmur3([]byte(in), 0); got != want {
			t.Errorf("murmur3(%q) = %#x, want %#x", in, got, want)
		}
	}
	// Line wrapping at 76 characters is part of the hash: 57 bytes fill one line.
	if FaviconHash(make([]byte, 57)) != int32(murmur3([]byte(strings.Repeat("A", 76)+"\n"), 0)) {
		t.Error("57-byte icon: want exactly one wrapped line")
	}
	if FaviconHash(make([]byte, 60)) != int32(murmur3([]byte(strings.Repeat("A", 76)+"\nAAAA\n"), 0)) {
		t.Error("60-byte icon: want a second line")
	}
}
