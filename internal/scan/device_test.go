package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

func TestScanIdentifiesInternalEndpoint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-Powered-By", "ASP.NET")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	fp := &fingerprint.Options{HTTP: true, JARM: true}

	// httptest's certificate is a CA, so look at inspect's result directly.
	st := handshakeState(t, srv.Listener.Addr().String())
	info, d := inspect(context.Background(), "127.0.0.1", port, srv.Listener.Addr().String(), st, pqcTestTimeout, PQCOptions{Enabled: true}, fp)
	if d == nil || len(d.JARM) != 62 {
		t.Fatalf("device = %+v", d)
	}
	if runtime.GOOS == "linux" {
		// The server is this test binary, and the agent can see that.
		if d.Process == nil || !strings.HasSuffix(d.Process.Name, ".test") || d.Process.TLSLibrary != "go" || !d.Process.MLKEM {
			t.Fatalf("process = %+v", d.Process)
		}
		if len(info.CryptoLibs) != 1 || info.CryptoLibs[0].Name != "go" {
			t.Errorf("readiness should use the process's own library, got %+v", info.CryptoLibs)
		}
	} else if d.Label != "Microsoft IIS 10.0" {
		t.Errorf("label = %q", d.Label)
	}
	if b, _ := json.Marshal(client.Cert{Device: d}); !strings.Contains(string(b), `"device":{"label":`) {
		t.Errorf("wire format: %s", b)
	}

	// Switched off: no device at all.
	if _, d := inspect(context.Background(), "127.0.0.1", port, srv.Listener.Addr().String(), st, pqcTestTimeout, PQCOptions{}, nil); d != nil {
		t.Errorf("fingerprinting off, got %+v", d)
	}
}

func TestEndpointProcessElsewhere(t *testing.T) {
	if p := endpointProcess("192.0.2.10", "443"); p != nil {
		t.Errorf("another host's process: %+v", p)
	}
}

// fakeProc builds a /proc with nginx on :443, haproxy on 10.0.0.5:443 and
// docker-proxy on :8443 forwarding to envoy in a container.
func fakeProc(t *testing.T) procFS {
	t.Helper()
	root := t.TempDir()
	write := func(p, s string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(to, p string) {
		p = filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
	}
	row := func(addr string, port, inode int, state string) string {
		return fmt.Sprintf("   0: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1\n", addr, port, state, inode)
	}
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	write("net/tcp", head+row("0500000A", 443, 999, "01")+row("00000000", 443, 100, "0A")+row("0500000A", 443, 200, "0A")+row("00000000", 8443, 300, "0A"))
	// The container's own network namespace.
	write("40/net/tcp", head+row("00000000", 443, 400, "0A"))
	write("40/net/fib_trie", "Local:\n  +-- 172.17.0.0/16\n     |-- 172.17.0.2\n        /32 host LOCAL\n")

	proc := func(pid, inode int, ns, name, content, cmd string) {
		d := fmt.Sprint(pid)
		write("bin/"+name, content)
		link(filepath.Join(root, "bin", name), d+"/exe")
		link(fmt.Sprintf("socket:[%d]", inode), d+"/fd/6")
		link(ns, d+"/ns/net")
		link("/", d+"/root")
		write(d+"/cmdline", strings.ReplaceAll(cmd, " ", "\x00")+"\x00")
	}
	proc(10, 100, "net:[1]", "nginx", "\x00nginx/1.24.0\x00", "nginx: master")
	proc(11, 100, "net:[1]", "nginx2", "", "nginx: worker")
	proc(20, 200, "net:[1]", "haproxy", "\x003.0.5-8e879a5\x00 OpenSSL 3.5.1 1 Jul 2025", "haproxy -f x")
	proc(30, 300, "net:[1]", "docker-proxy", "", "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 8443 -container-ip 172.17.0.2 -container-port 443")
	proc(40, 400, "net:[2]", "envoy", "\x00OpenSSL 1.1.1 (compatible; BoringSSL)\x00 X25519MLKEM768", "envoy -c x")

	// nginx loads its TLS library from disk.
	write("lib/libcrypto.so.3", "\x00OpenSSL 3.0.13 30 Jan 2024\x00")
	write("10/maps", "7f00-7f01 r-xp 0000 08:01 1 "+filepath.Join(root, "lib/libcrypto.so.3")+"\n7f01-7f02 r-xp 0000 08:01 1 /usr/lib/libc.so.6\n")
	return procFS(root)
}

func TestLinuxListener(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("proc filesystem")
	}
	fs := fakeProc(t)
	p := fs.listener(net.ParseIP("10.0.0.9"), 443)
	if p == nil || p.Name != "nginx" || p.Version != "1.24.0" || p.TLSLibrary != "openssl" || p.TLSLibraryVer != "3.0.13" || p.MLKEM {
		t.Errorf("wildcard listener = %+v", p)
	}
	p = fs.listener(net.ParseIP("10.0.0.5"), 443)
	if p == nil || p.Name != "haproxy" || p.Version != "3.0.5" || p.TLSLibraryVer != "3.5.1" || !p.MLKEM {
		t.Errorf("exact address must win: %+v", p)
	}
	p = fs.listener(net.ParseIP("10.0.0.9"), 8443)
	if p == nil || p.Name != "envoy" || !p.Container || p.TLSLibrary != "boringssl" || !p.MLKEM {
		t.Errorf("behind docker-proxy = %+v", p)
	}
	if p = fs.listener(net.ParseIP("10.0.0.9"), 9999); p != nil {
		t.Errorf("nothing listens there: %+v", p)
	}
	if ip, port, ok := parseProcAddr("0000000000000000FFFF00000100007F:01BB"); !ok || port != 443 || !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("mapped address = %v %d %v", ip, port, ok)
	}
}

func TestWindowsListener(t *testing.T) {
	parse := func(s string) *fingerprint.Process {
		t.Helper()
		var w winListener
		if err := json.Unmarshal([]byte(s), &w); err != nil {
			t.Fatal(err)
		}
		return w.process()
	}
	p := parse(`{"pid":4,"path":"","version":"","build":26100,"iis":"Version 10.0","modules":[]}`)
	if p.Product != "iis" || p.Version != "10.0" || p.TLSLibrary != "schannel" || !p.MLKEM {
		t.Errorf("IIS on Server 2025 = %+v", p)
	}
	if p = parse(`{"pid":4,"build":20348,"iis":"Version 10.0"}`); p.MLKEM {
		t.Errorf("Server 2022 has no ML-KEM in Schannel: %+v", p)
	}
	p = parse(`{"pid":900,"path":"C:\\Apache24\\bin\\httpd.exe","version":"2.4.62","build":20348,"modules":[{"path":"C:\\Windows\\System32\\schannel.dll","version":"10"},{"path":"C:\\Apache24\\bin\\libcrypto-3-x64.dll","version":"3.5.2"}]}`)
	if p.Name != "httpd" || p.Version != "2.4.62" || p.TLSLibrary != "openssl" || p.TLSLibraryVer != "3.5.2" || !p.MLKEM {
		t.Errorf("Apache on Windows = %+v", p)
	}
}

func TestAppInCommandAndVersions(t *testing.T) {
	if got := appInCommand("java", []string{"java", "-Dcatalina.home=/opt/tc", "org.apache.catalina.startup.Bootstrap"}); got != "tomcat" {
		t.Errorf("got %q", got)
	}
	if got := appInCommand("python3.12", []string{"python3", "/usr/bin/gunicorn", "app"}); got != "gunicorn" {
		t.Errorf("got %q", got)
	}
	if got := lsofFields("p123\nf5\nn/usr/lib/libssl.dylib\np456\n", 'p'); len(got) != 2 || got[0] != "123" {
		t.Errorf("lsof pids = %v", got)
	}
	for v, want := range map[string]bool{"27": true, "27.0.1": true, "21.0.4": false, "1.8.0_401": false, "": false} {
		if javaHasMLKEM(v) != want {
			t.Errorf("javaHasMLKEM(%q) = %v", v, !want)
		}
	}
}

func TestCheckLiveHostReportsNothingWhenUnreachable(t *testing.T) {
	r := CheckLiveHost(context.Background(), "nothing.invalid", nil, PQCOptions{Enabled: true}, &fingerprint.Options{HTTP: true})
	if r.Status != "unreachable" || r.Device != nil || r.PQC != nil {
		t.Errorf("got %+v", r)
	}
}

func TestCheckLiveHostTriesEveryPort(t *testing.T) {
	a := httptest.NewTLSServer(http.NotFoundHandler())
	defer a.Close()
	b := httptest.NewTLSServer(http.NotFoundHandler())
	defer b.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	_, closedPort, _ := net.SplitHostPort(closed.Addr().String())
	closed.Close()
	_, pa, _ := net.SplitHostPort(a.Listener.Addr().String())
	_, pb, _ := net.SplitHostPort(b.Listener.Addr().String())

	r := CheckLiveHost(context.Background(), "127.0.0.1", []string{closedPort, pa, pb}, PQCOptions{}, nil)
	if r.Status != "serving" || r.Addr != "127.0.0.1:"+pa {
		t.Fatalf("primary = %+v", r)
	}
	if len(r.OtherPorts) != 1 || r.OtherPorts[0].Addr != "127.0.0.1:"+pb || r.OtherPorts[0].Serial == "" {
		t.Fatalf("other ports = %+v", r.OtherPorts)
	}

	r = CheckLiveHost(context.Background(), "127.0.0.1", []string{closedPort}, PQCOptions{}, nil)
	if r.Status != "unreachable" || r.Error != "connection refused on port "+closedPort {
		t.Fatalf("closed = %+v", r)
	}
}
