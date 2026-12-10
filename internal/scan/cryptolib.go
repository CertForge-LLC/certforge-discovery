package scan

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/certforge-llc/certforge-discovery/internal/client"
)

// libGlobs are where TLS libraries usually live on Linux.
var libGlobs = []string{
	"/lib/libcrypto.so*", "/lib64/libcrypto.so*",
	"/usr/lib/libcrypto.so*", "/usr/lib64/libcrypto.so*",
	"/usr/lib/*-linux-gnu/libcrypto.so*", "/lib/*-linux-gnu/libcrypto.so*",
	"/usr/local/lib/libcrypto.so*", "/usr/local/lib64/libcrypto.so*",
	"/usr/local/ssl/lib*/libcrypto.so*", "/opt/*/lib*/libcrypto.so*",
	"/usr/lib/libssl.so*", "/usr/lib64/libssl.so*", "/usr/lib/*-linux-gnu/libssl.so*",
	"/usr/local/lib/libssl.so*", "/usr/local/lib64/libssl.so*",
}

// serverBinaries often link a TLS library statically (Envoy and many nginx
// builds bundle BoringSSL or OpenSSL), so we scan them too.
var serverBinaries = []string{
	"/usr/sbin/nginx", "/usr/local/nginx/sbin/nginx", "/usr/local/openresty/nginx/sbin/nginx",
	"/usr/sbin/haproxy", "/usr/local/sbin/haproxy",
	"/usr/local/bin/envoy", "/usr/bin/envoy",
	"/usr/bin/openssl", "/usr/local/bin/openssl", "/usr/local/ssl/bin/openssl",
}

var (
	reOpenSSL  = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?) `)
	reLibreSSL = regexp.MustCompile(`LibreSSL (\d+\.\d+\.\d+)`)
)

// DetectCryptoLibs finds TLS libraries on this host and whether each has
// ML-KEM. Linux only; returns nil elsewhere.
func DetectCryptoLibs() []client.CryptoLib {
	if runtime.GOOS != "linux" {
		return nil
	}
	var paths []string
	for _, g := range libGlobs {
		m, _ := filepath.Glob(g)
		paths = append(paths, m...)
	}
	paths = append(paths, serverBinaries...)
	return detectCryptoLibsIn(paths)
}

func detectCryptoLibsIn(paths []string) []client.CryptoLib {
	seen := map[string]bool{}
	seenLib := map[string]bool{}
	var out []client.CryptoLib
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		if lib, ok := inspectLib(real); ok {
			key := lib.Name + " " + lib.Version + " " + strconv.FormatBool(lib.MLKEM)
			if seenLib[key] {
				continue // libssl + libcrypto, or a symlinked copy, of the same build
			}
			seenLib[key] = true
			lib.Path = p
			out = append(out, lib)
		}
	}
	if len(out) > 0 {
		for _, l := range out {
			log.Printf("[pqc] %s %s at %s (ML-KEM: %v)", l.Name, l.Version, l.Path, l.MLKEM)
		}
	}
	return out
}

// inspectLib scans a binary for TLS library version strings and ML-KEM group names.
func inspectLib(path string) (client.CryptoLib, bool) {
	f, err := os.Open(path)
	if err != nil {
		return client.CryptoLib{}, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return client.CryptoLib{}, false
	}

	var lib client.CryptoLib
	var boring, mlkemName bool
	const chunk, overlap = 1 << 20, 64
	r := bufio.NewReaderSize(f, chunk)
	buf := make([]byte, chunk+overlap)
	carry := 0
	for {
		n, err := io.ReadFull(r, buf[carry:])
		win := buf[:carry+n]
		if lib.Version == "" {
			if m := reOpenSSL.FindSubmatch(win); m != nil {
				lib.Name, lib.Version = "openssl", string(m[1])
			} else if m := reLibreSSL.FindSubmatch(win); m != nil {
				lib.Name, lib.Version = "libressl", string(m[1])
			}
		}
		if !boring && bytes.Contains(win, []byte("BoringSSL")) {
			boring = true
		}
		if !mlkemName && (bytes.Contains(win, []byte("X25519MLKEM768")) || bytes.Contains(win, []byte("ML-KEM-768"))) {
			mlkemName = true
		}
		if err != nil {
			break
		}
		carry = copy(buf, win[len(win)-overlap:])
	}

	switch {
	case boring: // BoringSSL also says "OpenSSL 1.1.1 (compatible; BoringSSL)"
		lib.Name, lib.Version = "boringssl", ""
		lib.MLKEM = mlkemName
	case lib.Name == "openssl":
		lib.MLKEM = opensslHasMLKEM(lib.Version) || mlkemName
	case lib.Name == "libressl":
		lib.MLKEM = mlkemName
	default:
		return client.CryptoLib{}, false
	}
	return lib, true
}

// opensslHasMLKEM: ML-KEM and the X25519MLKEM768 group are built in from OpenSSL 3.5.
func opensslHasMLKEM(v string) bool {
	parts := strings.SplitN(strings.TrimRight(v, "abcdefghijklmnopqrstuvwxyz"), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	return major > 3 || (major == 3 && minor >= 5)
}

// isSameHost reports whether host refers to the machine the agent runs on, so
// the host's TLS libraries describe the endpoint.
func isSameHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if hn, err := os.Hostname(); err == nil && strings.EqualFold(host, hn) {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}
