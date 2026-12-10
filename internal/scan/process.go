package scan

import (
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/certforge-llc/certforge-discovery/fingerprint"
	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// Which process answers on a port of this host, its version, and the TLS
// library it really uses. Programs are identified by reading their files, never
// by running them. Seeing other users' processes needs root (or Administrator).

// endpointProcess returns the process listening on ip:port, or nil when ip is
// not this host or the owner can't be seen.
func endpointProcess(ip, port string) *fingerprint.Process {
	addr := net.ParseIP(ip)
	n, err := strconv.Atoi(port)
	if addr == nil || err != nil || !isSameHost(ip) {
		return nil
	}
	switch runtime.GOOS {
	case "linux":
		return procFS("/proc").listener(addr, n)
	case "darwin":
		return darwinListener(n)
	case "windows":
		return windowsListener(n)
	}
	return nil
}

// processLibs is the process's TLS library as readiness input. ok is false
// when the library is unknown or we can't tell whether it has ML-KEM.
func processLibs(p *fingerprint.Process) (libs []client.CryptoLib, ok bool) {
	if p == nil {
		return nil, false
	}
	switch p.TLSLibrary {
	case "openssl", "boringssl", "libressl", "go", "schannel", "jsse":
		where := p.TLSLibraryPath
		if where == "" {
			where = p.Path
		}
		return []client.CryptoLib{{Name: p.TLSLibrary, Version: p.TLSLibraryVer, Path: where, MLKEM: p.MLKEM}}, true
	}
	return nil, false
}

// ── Linux ─────────────────────────────────────────────────────────────────────

// procFS is the root of a proc filesystem.
type procFS string

func (fs procFS) path(pid int, elem ...string) string {
	return filepath.Join(append([]string{string(fs), strconv.Itoa(pid)}, elem...)...)
}

func (fs procFS) pids() []int {
	ents, _ := os.ReadDir(string(fs))
	var out []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

// listenInode finds the socket listening on ip:port in a net directory. A
// socket bound to the exact address wins over a wildcard one; nil ip means any.
func listenInode(netDir string, ip net.IP, port int) string {
	wildcard := ""
	for _, f := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile(filepath.Join(netDir, f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			c := strings.Fields(line)
			if len(c) < 10 || c[3] != "0A" { // LISTEN
				continue
			}
			a, p, ok := parseProcAddr(c[1])
			if !ok || p != port {
				continue
			}
			if ip != nil && a.Equal(ip) {
				return c[9]
			}
			if wildcard == "" && (ip == nil || a.IsUnspecified()) {
				wildcard = c[9]
			}
		}
	}
	return wildcard
}

// parseProcAddr reads "0100007F:01BB": 32-bit words in host (little-endian) order.
func parseProcAddr(s string) (net.IP, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	port, perr := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || perr != nil || (len(b) != 4 && len(b) != 16) {
		return nil, 0, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	return net.IP(b), int(port), true
}

// owner returns the lowest pid among pids holding the socket.
func (fs procFS) owner(inode string, pids []int) int {
	want := "socket:[" + inode + "]"
	for _, pid := range pids {
		fds, err := os.ReadDir(fs.path(pid, "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if l, _ := os.Readlink(fs.path(pid, "fd", fd.Name())); l == want {
				return pid
			}
		}
	}
	return 0
}

func (fs procFS) cmdline(pid int) []string {
	b, _ := os.ReadFile(fs.path(pid, "cmdline"))
	return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
}

func (fs procFS) listener(ip net.IP, port int) *fingerprint.Process {
	inode := listenInode(filepath.Join(string(fs), "net"), ip, port)
	if inode == "" || inode == "0" {
		return nil
	}
	pids := fs.pids()
	pid := fs.owner(inode, pids)
	if pid == 0 {
		return nil
	}
	container := false
	if args := fs.cmdline(pid); path.Base(args[0]) == "docker-proxy" {
		// Docker's port forwarder: look for the program inside the container.
		if pid = fs.behindDockerProxy(args, pids); pid == 0 {
			return nil
		}
		container = true
	}
	p := fs.describe(pid)
	if p != nil && container {
		p.Container = true
	}
	return p
}

// behindDockerProxy finds the process listening in the container that a
// docker-proxy command line forwards to.
func (fs procFS) behindDockerProxy(args []string, pids []int) int {
	opt := func(name string) string {
		for i, a := range args {
			if a == name && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	ip := net.ParseIP(opt("-container-ip"))
	port, err := strconv.Atoi(opt("-container-port"))
	if ip == nil || err != nil {
		return 0
	}
	byNS := map[string][]int{}
	var order []string
	for _, pid := range pids {
		ns, err := os.Readlink(fs.path(pid, "ns", "net"))
		if err != nil {
			continue
		}
		if byNS[ns] == nil {
			order = append(order, ns)
		}
		byNS[ns] = append(byNS[ns], pid)
	}
	for _, ns := range order {
		netDir := fs.path(byNS[ns][0], "net")
		routes, err := os.ReadFile(filepath.Join(netDir, "fib_trie"))
		if err != nil || !strings.Contains(string(routes), "|-- "+ip.String()+"\n") {
			continue
		}
		if inode := listenInode(netDir, ip, port); inode != "" {
			if pid := fs.owner(inode, byNS[ns]); pid != 0 {
				return pid
			}
		}
	}
	return 0
}

var (
	reTLSLibFile = regexp.MustCompile(`/(libssl|libcrypto|libgnutls|libnss3|libssl3|libwolfssl)[^/]*$`)
	reSoVersion  = regexp.MustCompile(`\.so\.([\d.]+)$`)
)

// describe reads what a running process is from its files.
func (fs procFS) describe(pid int) *fingerprint.Process {
	exe, err := os.Readlink(fs.path(pid, "exe"))
	if err != nil {
		return nil
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	p := &fingerprint.Process{Name: path.Base(exe), Path: exe}
	p.Product = appInCommand(p.Name, fs.cmdline(pid))

	// Loaded libraries, opened through the process's own root so container
	// paths work.
	maps, _ := os.ReadFile(fs.path(pid, "maps"))
	seen := map[string]bool{}
	var libs []string
	for _, line := range strings.Split(string(maps), "\n") {
		if i := strings.IndexByte(line, '/'); i >= 0 {
			if f := strings.TrimSuffix(line[i:], " (deleted)"); !seen[f] && reTLSLibFile.MatchString(f) {
				seen[f] = true
				libs = append(libs, f)
			}
		}
	}
	root := fs.path(pid, "root")
	identifyBinary(p, fs.path(pid, "exe"), libs, func(f string) string { return root + f })
	if p.Name == "java" {
		p.TLSLibrary = "jsse"
		p.TLSLibraryVer = javaVersion(root + path.Join(path.Dir(exe), "..", "release"))
		p.MLKEM = javaHasMLKEM(p.TLSLibraryVer)
	}
	return p
}

// ── Shared ────────────────────────────────────────────────────────────────────

// programVersion finds a program's own version in its binary.
var programVersion = map[string]*regexp.Regexp{
	"nginx":     regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`),
	"openresty": regexp.MustCompile(`openresty/(\d+\.\d+\.\d+(?:\.\d+)?)`),
	"apache2":   regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`),
	"httpd":     regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`),
	"lighttpd":  regexp.MustCompile(`lighttpd/(\d+\.\d+\.\d+)`),
	"haproxy":   regexp.MustCompile(`\x00(\d\.\d{1,2}\.\d{1,3})(?:-[0-9a-f]{7,}|-\d[\w.~+-]*)?\x00`),
	"node":      regexp.MustCompile(`nodejs\.org/download/release/v(\d+\.\d+\.\d+)/`),
}

// identifyBinary fills in version and TLS library from the program file and
// the TLS libraries it has loaded. open maps a library path to a readable one.
func identifyBinary(p *fingerprint.Process, exe string, libs []string, open func(string) string) {
	if re := programVersion[p.Name]; re != nil {
		p.Version = findInFile(exe, re)
		if p.Name == "nginx" && p.Version == "" {
			if v := findInFile(exe, programVersion["openresty"]); v != "" {
				p.Name, p.Version = "openresty", v
			}
		}
	}
	if bi, err := buildinfo.ReadFile(exe); err == nil {
		p.TLSLibrary, p.TLSLibraryVer = "go", strings.TrimPrefix(strings.Fields(bi.GoVersion + " ")[0], "go")
		p.MLKEM = atLeast(p.TLSLibraryVer, 1, 24)
		if v := strings.TrimPrefix(bi.Main.Version, "v"); v != "" && v[0] >= '0' && v[0] <= '9' && !strings.HasPrefix(v, "0.0.0-") {
			p.Version, _, _ = strings.Cut(v, "+")
		}
		return
	}
	for _, f := range libs {
		if lib, ok := inspectLib(open(f)); ok {
			p.TLSLibrary, p.TLSLibraryVer, p.MLKEM, p.TLSLibraryPath = lib.Name, lib.Version, lib.MLKEM, f
			return
		}
	}
	for _, f := range libs {
		name := map[string]string{"libgnutls": "gnutls", "libnss3": "nss", "libssl3": "nss", "libwolfssl": "wolfssl"}[reTLSLibFile.FindStringSubmatch(f)[1]]
		if name == "" {
			continue
		}
		p.TLSLibrary, p.TLSLibraryPath = name, f
		if m := reSoVersion.FindStringSubmatch(f); m != nil && name == "wolfssl" {
			p.TLSLibraryVer = m[1]
		}
		return
	}
	if lib, ok := inspectLib(exe); ok { // linked in
		p.TLSLibrary, p.TLSLibraryVer, p.MLKEM = lib.Name, lib.Version, lib.MLKEM
	}
}

// appInCommand names the server a language runtime is running.
func appInCommand(name string, args []string) string {
	cmd := strings.ToLower(strings.Join(args, " "))
	var apps []string
	switch {
	case name == "java":
		apps = []string{"catalina:tomcat", "tomcat", "jboss:wildfly", "wildfly", "weblogic", "websphere", "com.ibm.ws:websphere", "jetty"}
	case strings.HasPrefix(name, "python"):
		apps = []string{"gunicorn", "uvicorn", "uwsgi"}
	}
	for _, a := range apps {
		find, app, ok := strings.Cut(a, ":")
		if !ok {
			app = find
		}
		if strings.Contains(cmd, find) {
			return app
		}
	}
	return ""
}

// findInFile returns the first group of the first match of re in a file.
func findInFile(file string, re *regexp.Regexp) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	const chunk, overlap = 1 << 20, 256
	buf := make([]byte, chunk+overlap)
	carry := 0
	for {
		n, err := io.ReadFull(f, buf[carry:])
		win := buf[:carry+n]
		if m := re.FindSubmatch(win); m != nil {
			return string(m[1])
		}
		if err != nil {
			return ""
		}
		carry = copy(buf, win[len(win)-overlap:])
	}
}

// atLeast compares a dotted version with major.minor.
func atLeast(v string, major, minor int) bool {
	var a, b int
	if n, _ := fmt.Sscanf(v, "%d.%d", &a, &b); n == 0 {
		return false
	}
	return a > major || (a == major && b >= minor)
}

func javaVersion(releaseFile string) string {
	b, err := os.ReadFile(releaseFile)
	if err != nil {
		return ""
	}
	if m := regexp.MustCompile(`JAVA_VERSION="([^"]+)"`).FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

// javaHasMLKEM: hybrid key exchange arrived in JDK 27 (JEP 527).
func javaHasMLKEM(v string) bool { return atLeast(v, 27, 0) }

// ── macOS ─────────────────────────────────────────────────────────────────────

func darwinListener(port int) *fingerprint.Process {
	out, err := runCmd("lsof", "-nP", "-iTCP:"+strconv.Itoa(port), "-sTCP:LISTEN", "-Fp")
	if err != nil {
		return nil
	}
	pids := lsofFields(out, 'p')
	if len(pids) == 0 {
		return nil
	}
	exe, err := runCmd("ps", "-p", pids[0], "-o", "comm=")
	if exe = strings.TrimSpace(exe); err != nil || exe == "" {
		return nil
	}
	p := &fingerprint.Process{Name: path.Base(exe), Path: exe}
	args, _ := runCmd("ps", "-p", pids[0], "-o", "args=")
	p.Product = appInCommand(p.Name, []string{args})
	var libs []string
	if txt, err := runCmd("lsof", "-nP", "-p", pids[0], "-d", "txt", "-Fn"); err == nil {
		for _, f := range lsofFields(txt, 'n') {
			if reTLSLibFile.MatchString(f) {
				libs = append(libs, f)
			}
		}
	}
	identifyBinary(p, exe, libs, func(f string) string { return f })
	if p.Name == "java" {
		p.TLSLibrary = "jsse"
		p.TLSLibraryVer = javaVersion(path.Join(path.Dir(exe), "..", "release"))
		p.MLKEM = javaHasMLKEM(p.TLSLibraryVer)
	}
	return p
}

// lsofFields picks one field out of lsof -F output.
func lsofFields(out string, field byte) []string {
	var v []string
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 1 && l[0] == field {
			v = append(v, l[1:])
		}
	}
	return v
}

// ── Windows ───────────────────────────────────────────────────────────────────

type winListener struct {
	PID     int    `json:"pid"`
	Path    string `json:"path"`
	Version string `json:"version"`
	Args    string `json:"args"`
	Build   int    `json:"build"` // Windows build, e.g. 26100
	IIS     string `json:"iis"`   // IIS version when the W3SVC service is running
	Modules []struct {
		Path    string `json:"path"`
		Version string `json:"version"`
	} `json:"modules"`
}

func windowsListener(port int) *fingerprint.Process {
	out, err := runPS(fmt.Sprintf(`$ErrorActionPreference='SilentlyContinue';`+
		`$c=Get-NetTCPConnection -State Listen -LocalPort %d | Select-Object -First 1; if(-not $c){exit};`+
		`$p=Get-Process -Id $c.OwningProcess;`+
		`$iis='';if((Get-Service W3SVC).Status -eq 'Running'){$iis=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp').VersionString};`+
		`$m=@($p.Modules | Where-Object {$_.ModuleName -match '^(libssl|libcrypto|schannel|ssleay32)'} | ForEach-Object {@{path=$_.FileName;version=$_.FileVersionInfo.ProductVersion}});`+
		`@{pid=[int]$c.OwningProcess;path=[string]$p.Path;version=[string]$p.MainModule.FileVersionInfo.ProductVersion;`+
		`args=[string](Get-CimInstance Win32_Process -Filter "ProcessId=$($c.OwningProcess)").CommandLine;`+
		`build=[Environment]::OSVersion.Version.Build;iis=[string]$iis;modules=$m} | ConvertTo-Json -Compress -Depth 3`, port))
	if err != nil {
		return nil
	}
	var w winListener
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &w) != nil || w.PID == 0 {
		return nil
	}
	return w.process()
}

func (w winListener) process() *fingerprint.Process {
	// Schannel got the hybrid groups in Windows 11 24H2 / Server 2025 (July
	// 2026 update). They are off until enabled.
	schannel := func(p *fingerprint.Process) *fingerprint.Process {
		p.TLSLibrary, p.TLSLibraryVer, p.MLKEM = "schannel", "10.0."+strconv.Itoa(w.Build), w.Build >= 26100
		return p
	}
	if w.PID == 4 { // the kernel's HTTP.sys terminates TLS for IIS and others
		p := &fingerprint.Process{Name: "http.sys"}
		if w.IIS != "" {
			p.Product, p.Version = "iis", strings.TrimPrefix(w.IIS, "Version ")
		}
		return schannel(p)
	}
	if w.Path == "" {
		return nil
	}
	base := w.Path[strings.LastIndexAny(w.Path, `\/`)+1:]
	if strings.HasSuffix(strings.ToLower(base), ".exe") {
		base = base[:len(base)-4]
	}
	p := &fingerprint.Process{Name: strings.ToLower(base), Path: w.Path}
	p.Product = appInCommand(p.Name, []string{w.Args})
	identifyBinary(p, w.Path, nil, func(f string) string { return f })
	if p.Version == "" {
		p.Version, _, _ = strings.Cut(w.Version, " ")
	}
	if p.Name == "java" {
		p.TLSLibrary, p.TLSLibraryVer = "jsse", javaVersion(filepath.Join(filepath.Dir(w.Path), "..", "release"))
		p.MLKEM = javaHasMLKEM(p.TLSLibraryVer)
		return p
	}
	if p.TLSLibrary != "" {
		return p
	}
	sch := false
	for _, m := range w.Modules {
		lower := strings.ToLower(m.Path)
		if strings.HasSuffix(lower, "schannel.dll") {
			sch = true
			continue
		}
		p.TLSLibrary, p.TLSLibraryPath = "openssl", m.Path
		p.TLSLibraryVer, _, _ = strings.Cut(m.Version, " ")
		p.MLKEM = opensslHasMLKEM(p.TLSLibraryVer)
		return p
	}
	if sch {
		return schannel(p)
	}
	return p
}
