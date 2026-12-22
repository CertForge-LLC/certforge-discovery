# certforge-discovery

Certificate discovery agent for [CertForge](https://certgov.app). Finds TLS certificates across your infrastructure and reports them to CertForge for governance, expiry tracking, and compliance.

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

---

Most certificate problems start with not knowing what you have. **certforge-discovery** scans your infrastructure for TLS certificates — public CT logs, live network endpoints, local filesystems, and Kubernetes secrets — and surfaces them in CertForge so you can track, govern, and renew them before they cause an outage.

## What it scans

| Source | What it finds |
|--------|--------------|
| **CT log** | All certificates ever issued for your domains (via crt.sh) |
| **TLS scan** | Certificates live on network endpoints — hostnames, IPs, CIDR ranges |
| **Local filesystem** | Cert files on the host (`/etc/ssl`, nginx, apache, letsencrypt paths) |
| **Kubernetes** | All `kubernetes.io/tls` secrets across every namespace |

## Prerequisites

No CertForge account required for standalone scanning — use `-domain`, `-target`, and `-out` to scan and save results locally without any account. A CertForge account unlocks full governance workflows, expiry tracking, alerting, and the continuous agent mode.

## Installation

Download the binary for your platform from the [latest release](https://github.com/CertForge-LLC/certforge-discovery/releases/latest):

```bash
# Linux (AMD64)
curl -Lo certforge-discovery https://github.com/CertForge-LLC/certforge-discovery/releases/latest/download/certforge-discovery-linux-amd64
chmod +x certforge-discovery
sudo mv certforge-discovery /usr/local/bin/
```

**Verify the download** (optional but recommended):

```bash
curl -Lo checksums.txt https://github.com/CertForge-LLC/certforge-discovery/releases/latest/download/checksums.txt
sha256sum -c checksums.txt --ignore-missing
```

Or install from source (requires Go 1.21+):

```bash
go install github.com/certforge-llc/certforge-discovery/cmd/certforge-discovery@latest
```

## Quick start

### Without a CertForge account

Scan any domain or network target and write results locally — no account needed:

```bash
# CT log scan → pretty table to stdout
certforge-discovery scan -domain example.com

# CT log + TLS live scan → CSV file
certforge-discovery scan -domain example.com -target 10.0.1.0/24 -out certs.csv

# Local filesystem scan → JSON file
certforge-discovery scan -local -out certs.json

# All sources → JSON
certforge-discovery scan -domain example.com -target 10.0.1.0/24 -local -k8s -out certs.json
```

### With a CertForge account

**Option A — mTLS enrollment (recommended)**

mTLS connects directly to the CertForge agent endpoint on port 8443, bypassing Cloudflare.

1. Go to **Integrations → Connector Agents** in CertForge
2. Click **+ Enroll Agent** and choose type **Discovery**
3. Give it a label (e.g. `prod-scanner`) and copy the one-time token

```bash
certforge-discovery enroll \
  -url    https://app.certgov.app \
  -label  prod-scanner
```

The command asks for the token. In a script, set `CERTGOV_ENROLL_TOKEN` instead.

The server's certificate is checked during enrollment. If you run your own server with a private CA, add `-ca <file>` with that CA's certificate (PEM).

This writes `client.crt`, `client.key`, and `server.crt` to `~/.certforge-discovery/` and updates `~/.certforge-discovery/config.yaml` with the `mtls_*` fields automatically.

**Option B — API key setup (legacy)**

```bash
certforge-discovery setup
```

Picks your data region and writes an API key to `~/.certforge-discovery/config.yaml`.

---

**Run a scan:**

```bash
certforge-discovery scan
```

Results appear immediately in **CertForge → Discovery**.

**Run continuously** (recommended — re-scans on the configured interval, default 6h):

```bash
certforge-discovery agent
```

## Scan flags

```
-config <path>         Config file (default: ~/.certforge-discovery/config.yaml)
-domain <domain>       Scan CT log for this domain (repeatable)
-target <host>         TLS-scan this host, IP, or CIDR (repeatable)
-ports <ports>         Ports for TLS scan (default: 443,8443)
-local                 Scan local filesystem for cert files
-k8s                   Scan Kubernetes TLS secrets
-k8s-namespace <ns>    Limit K8s scan to this namespace (repeatable; default: all namespaces)
-out <file>            Write to file (.csv or .json); stdout table if omitted
-dry-run               Print the JSON payload without posting to CertForge
-no-pqc                Skip the post-quantum readiness handshakes
-pqc-mldsa             Also check whether endpoints accept ML-DSA (post-quantum) certificates
-no-fingerprint        Don't identify the device or application behind each endpoint
-no-http-probe         Identify it without sending HTTP requests
```

## Device identification

Every TLS-scanned endpoint is labelled with what is answering on it, such as "Cloudflare CDN", "F5 BIG-IP", "FortiGate", "nginx 1.24.0" or "Microsoft IIS 10.0", with a confidence level and the evidence behind it. It is sent as `device` and shown in the `SERVED BY` column. Scan targets and the live checks CertGov hands to the agent both do this, and CertGov's own public scan uses the same code and signature table ([`fingerprint/`](fingerprint/)).

| Check | What it looks at |
|-------|------------------|
| DNS and address | The host's alias (CNAME) chain, and the address ranges Cloudflare, CloudFront and Fastly publish |
| Certificate | Subject and issuer of vendor default certificates (Fortinet, BIG-IP, Palo Alto, Sophos and others) |
| HTTP | One `HEAD /`. Only if that doesn't settle it, the page title and favicon of `/`. Redirects are followed once and only on the same host. The User-Agent is `CertGov-Discovery/<version> (+https://certgov.app)`. |
| TLS fingerprint | [JARM](https://github.com/salesforce/jarm), ten handshakes that are never completed. Only a hint: it never gives more than low confidence. |
| Process (agent's own host only) | Which program owns the port, its version, and the TLS library it uses. Linux, macOS and Windows; needs root or Administrator to see other users' processes. Programs are identified by reading their files, never by running them. Follows Docker's port forwarding into the container on Linux. |

**Confidence.** `high`: something only that product does, or two independent signs. `medium`: one sign that could have another cause, such as a `Server` header passed along by something in front. `low`: a hint.

**Front doors.** A CDN or load balancer is what terminates TLS, so it is the label. What is behind it goes in `backend`, and is `Unknown` unless the backend's own marks come through.

**Turning it off.** CertGov has an organization setting for the HTTP probe, which the agent follows. On the agent, `disable_http_probe: true` or `-no-http-probe` turns it off as well, and `disable_fingerprint: true` or `-no-fingerprint` turns off identification altogether.

**Adding a product.** Append an entry to `fingerprint/signatures.go`. `fingerprint/refresh-ipranges.sh` updates the address ranges.

## CA chain

Every certificate the agent finds is sent with the CAs above it and their key types, as `ca_chain`. CertGov uses it to find certificates that chain to a CA with an ECDSA P-256 key, which Chrome stops trusting on 2027-03-15.

- **Scanned endpoints:** the chain the server sends.
- **Certificate files and Kubernetes secrets:** the intermediates in the same file. With only the certificate, the issuing CA's key is read from its signature.
- **Windows certificate store:** the issuing CA's key, from the certificate's signature.

Public CAs are recognised with Mozilla's root list, which is built into the agent. The machine's own trust store is not used, so a private root installed there is not mistaken for a public one.

## Post-quantum (PQC) readiness

Post-quantum readiness is reported as two separate signals, because they are fixed in different ways:

1. **Key exchange** (`pqc.key_exchange_readiness`, also sent as `pqc.readiness` for older CertGov servers; `PQC KEX` column). Whether the server negotiates a hybrid ML-KEM key exchange. This protects traffic recorded today from being decrypted later ("harvest now, decrypt later"). Fixing it is a server or TLS library change. **The certificate does not change**, so this is the quick win.
2. **Certificate signature** (`pqc_cert` on every certificate from every source, and `pqc.cert_readiness` for a TLS endpoint; `PQC CERT` column). Whether the certificate itself is signed with a post-quantum algorithm. Fixing it needs a **re-issue from a CA that can sign with ML-DSA** (or SLH-DSA, or a composite ML-DSA algorithm), and clients that accept it.

The table prints one summary line for each signal, and the CSV has a column for each.

### Key exchange

| Readiness | Meaning |
|-----------|---------|
| `pqc_active` | The endpoint completes a TLS 1.3 handshake using a hybrid ML-KEM key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) when a client offers only that. It is quantum-safe for key exchange today. The certificate is judged separately below. |
| `config_change` | TLS 1.3 without ML-KEM, but the TLS library on the host has ML-KEM (OpenSSL 3.5+, or a BoringSSL build with X25519MLKEM768). Turning it on is a config change. |
| `upgrade_needed` | TLS 1.3 without ML-KEM, and the host's TLS library has no ML-KEM (for example OpenSSL 3.0 to 3.4). Upgrade the library first. |
| `tls13_no_pqc` | TLS 1.3 without ML-KEM, and the library is unknown because the endpoint is on another machine. Run the agent on that host to split this into `config_change` or `upgrade_needed`. |
| `legacy` | No TLS 1.3. ML-KEM needs TLS 1.3, so enable that first. |

### Certificate signature

| `pqc_cert` | Meaning |
|------------|---------|
| `pqc_signed` | The certificate's key and the issuer's signature both use ML-DSA (FIPS 204), SLH-DSA (FIPS 205) or a composite ML-DSA algorithm. For a TLS endpoint, `pqc.cert_readiness` is also `pqc_signed` when the `-pqc-mldsa` probe shows the endpoint serves an ML-DSA certificate to clients that ask for one, alongside its classical one. |
| `reissue_needed` | The certificate is RSA, ECDSA or EdDSA, or a post-quantum key signed by a classical CA. It has to be re-issued by a PQC-capable CA. |

Each certificate also carries `signature_algorithm` (for example `SHA256-RSA`, `ECDSA-SHA384` or `ML-DSA-65`), and `key_algorithm` names ML-DSA and SLH-DSA keys (for example `ml-dsa-65`).

How it works:

- **Network probe.** After the normal handshake, the agent makes one extra TLS 1.3 handshake per hybrid group, offering only that group. Servers that answer with a HelloRetryRequest for the group count as supporting it. TLS 1.2 endpoints get no extra handshakes.
- **TLS libraries on the agent host.** The agent looks for `libcrypto`/`libssl`, and for `nginx`, `haproxy`, `envoy` and `openssl` binaries that may link a library statically, and reads their version strings. These describe endpoints on the same host (`localhost`, a loopback address, or one of the host's own IPs) and certs found by `-local`. Linux only. When the agent can see which process owns the port, the library that process really uses is reported instead.
- **ML-DSA certificates (`-pqc-mldsa`, off by default).** The agent sends a ClientHello that offers only ML-DSA signature schemes. Servers choose their certificate before replying, so a ServerHello means the server has an ML-DSA certificate (`accepted`) and an alert means it doesn't (`rejected`). A second hello with a made-up scheme catches servers that ignore the offer (`inconclusive`).

Set `disable_pqc_probe: true` or `pqc_mldsa: true` in the config file to make these the defaults for the agent.

## Configuration

The config file lives at `~/.certforge-discovery/config.yaml` by default. Override with `-config <path>`.

```yaml
# URL of your CertForge instance (US East or EU West).
certforge_url: https://app.certgov.app

# ── Authentication — choose one ──────────────────────────────────────────────

# Option A: mTLS client certificate (recommended)
# Written by: certforge-discovery enroll -url ... -label ...
mtls_host: usagent.certgov.app   # printed by the enroll command
mtls_port: 8443                   # 8443 prod · 8444 preview/dev
mtls_cert: ~/.certforge-discovery/client.crt
mtls_key:  ~/.certforge-discovery/client.key
mtls_ca:   ~/.certforge-discovery/server.crt

# Option B: API key (legacy — comment out the mtls_* lines, uncomment below)
# api_key: cf_...                 # from CertForge Settings → API Keys

# ── Poll interval ─────────────────────────────────────────────────────────────

# How often the agent re-scans in continuous mode (default 6h).
poll_interval: 6h

# ── Optional scan settings ────────────────────────────────────────────────────

scan_local: false        # scan local filesystem for cert files
scan_k8s: false          # scan Kubernetes TLS secrets
kubeconfig: ""           # path to kubeconfig; empty = in-cluster config
k8s_namespaces:          # namespaces to scan; leave empty to scan all namespaces
  - default              # (empty = requires cluster-wide Secret list permission)
  - production
storage_paths:           # additional filesystem paths to scan (beyond the defaults)
  - /opt/app/certs

# ── Post-quantum readiness ────────────────────────────────────────────────────

disable_pqc_probe: false # skip the extra ML-KEM handshakes on TLS 1.3 endpoints
pqc_mldsa: false         # also check whether endpoints accept ML-DSA certificates

# ── Device identification ─────────────────────────────────────────────────────

disable_http_probe: false   # identify devices without sending HTTP requests
disable_fingerprint: false  # don't identify the device or application at all
```

**Local filesystem scan paths:** by default the agent scans `/etc/ssl/certs`, `/etc/nginx/ssl`, `/etc/nginx/certs`, `/etc/apache2/ssl`, `/etc/httpd/ssl`, `/etc/letsencrypt/live`, `/etc/letsencrypt/archive`, and `/etc/pki/tls/certs`. `/etc/ssl/private` is intentionally excluded — it contains private keys, not certificates.

**EU West (GDPR):**

```yaml
certforge_url: https://eu.certgov.app
mtls_host: eu-agent.certgov.app
mtls_port: 8443
# ... or api_key: cf_... for legacy auth
poll_interval: 6h
```

## Running as a systemd service

```ini
[Unit]
Description=CertForge Discovery Agent
After=network.target

[Service]
ExecStart=/usr/local/bin/certforge-discovery agent
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now certforge-discovery
```

## Running in Docker

**mTLS auth (recommended):**

```bash
# Write config from certforge-discovery enroll to /etc/certforge-discovery/
docker run -d --name certforge-discovery \
  -v /etc/certforge-discovery:/etc/certforge-discovery:ro \
  ghcr.io/certforge-llc/certforge-discovery:latest \
  agent -config /etc/certforge-discovery/config.yaml
```

**API key auth (legacy):**

```bash
docker run -d --name certforge-discovery \
  -e CERTFORGE_URL=https://app.certgov.app \
  -e API_KEY=cf_... \
  -v /etc/certforge-discovery/config.yaml:/etc/certforge-discovery/config.yaml:ro \
  ghcr.io/certforge-llc/certforge-discovery:latest
```

For local filesystem scanning, mount the paths you want scanned:

```bash
docker run -d --name certforge-discovery \
  -v /etc/certforge-discovery:/etc/certforge-discovery:ro \
  -v /etc/ssl/certs:/etc/ssl/certs:ro \
  -v /etc/nginx/ssl:/etc/nginx/ssl:ro \
  ghcr.io/certforge-llc/certforge-discovery:latest \
  agent -config /etc/certforge-discovery/config.yaml -local
```

Build from source:

```bash
docker build --build-arg VERSION=v0.1.20 -t certforge-discovery:latest .
```

## Running in Kubernetes

**mTLS auth (recommended):**

Store the mTLS credentials from `certforge-discovery enroll` in a Secret:

```bash
kubectl create secret generic certforge-discovery-mtls \
  --namespace certforge-system \
  --from-file=client.crt=~/.certforge-discovery/client.crt \
  --from-file=client.key=~/.certforge-discovery/client.key \
  --from-file=server.crt=~/.certforge-discovery/server.crt
```

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: certforge-discovery
  namespace: certforge-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: certforge-discovery
  template:
    metadata:
      labels:
        app: certforge-discovery
    spec:
      serviceAccountName: certforge-discovery
      volumes:
        - name: mtls
          secret:
            secretName: certforge-discovery-mtls
      containers:
        - name: agent
          image: ghcr.io/certforge-llc/certforge-discovery:latest
          volumeMounts:
            - name: mtls
              mountPath: /etc/certforge-discovery/creds
              readOnly: true
          env:
            - name: CERTFORGE_URL
              value: https://app.certgov.app
            - name: MTLS_HOST
              value: usagent.certgov.app
            - name: MTLS_PORT
              value: "8443"
            - name: MTLS_CERT
              value: /etc/certforge-discovery/creds/client.crt
            - name: MTLS_KEY
              value: /etc/certforge-discovery/creds/client.key
            - name: MTLS_CA
              value: /etc/certforge-discovery/creds/server.crt
```

**API key auth (legacy):**

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: certforge-discovery
  namespace: certforge-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: certforge-discovery
  template:
    metadata:
      labels:
        app: certforge-discovery
    spec:
      serviceAccountName: certforge-discovery
      containers:
        - name: agent
          image: ghcr.io/certforge-llc/certforge-discovery:latest
          env:
            - name: CERTFORGE_URL
              value: https://app.certgov.app
            - name: API_KEY
              valueFrom:
                secretKeyRef:
                  name: certforge-discovery-credentials
                  key: api_key
```

### Kubernetes secret scanning and RBAC

Enable with `scan_k8s: true` in your config. By default the agent reads `kubernetes.io/tls` secrets across **all namespaces**, which requires a ClusterRole:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: certforge-discovery
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
```

To limit scanning to specific namespaces, set `k8s_namespaces` in your config or use the `-k8s-namespace` flag. With namespace restrictions you can use a Role (not ClusterRole) bound to each namespace instead:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: certforge-discovery
  namespace: production   # repeat per namespace
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
```

The agent never reads `tls.key` — only `tls.crt` is accessed and only certificate metadata (not key material) is reported to CertForge.

## Corporate proxy

If your network requires an outbound proxy, set the standard environment variables before running:

```bash
export HTTPS_PROXY=http://proxy.corp.com:8080
export NO_PROXY=localhost,127.0.0.1,10.0.0.0/8
certforge-discovery scan -domain example.com
```

This applies to CT log queries (crt.sh) and CertForge API calls. Live TLS scanning (`-target`) makes direct TCP connections and is not proxied — run the agent on a host that can reach the targets directly.

For a systemd service, set the proxy in the unit file:

```ini
[Service]
Environment=HTTPS_PROXY=http://proxy.corp.com:8080
Environment=NO_PROXY=localhost,10.0.0.0/8
ExecStart=/usr/local/bin/certforge-discovery agent -domain example.com
```

## What is reported to CertForge

When a CertForge account is configured, the agent posts **certificate metadata only** to your CertForge region. The exact fields sent for each certificate:

| Field | Example | Notes |
|-------|---------|-------|
| `fingerprint` | `sha256:3f2a...` | SHA-256 of the DER-encoded cert |
| `serial` | `0x1A2B3C...` | Certificate serial number |
| `issuer` | `C=US, O=Let's Encrypt, CN=R11` | Issuer distinguished name |
| `subject` | `example.com` | Subject common name |
| `sans` | `example.com, www.example.com` | Subject alternative names |
| `not_before` | `2024-01-01T00:00:00Z` | Validity start |
| `not_after` | `2024-04-01T00:00:00Z` | Expiry |
| `source` | `ct_log`, `tls_scan`, `local`, `k8s` | How the cert was found |
| `source_detail` | `192.168.1.50:443` | Specific endpoint or path |
| `seen_deployed` | `true` | Whether a live TLS handshake confirmed it |
| `eku` | `["TLS Web Server Authentication"]` | Extended key usages |
| `pqc` | `{"readiness": "config_change", "tls_version": "1.3", "key_exchange": "X25519", "crypto_libs": [{"name": "openssl", "version": "3.5.1", "path": "/usr/lib64/libcrypto.so.3", "ml_kem": true}]}` | Post-quantum readiness (see [above](#post-quantum-pqc-readiness)); `crypto_libs` only for same-host endpoints and local certs |
| `device` | `{"label": "nginx 1.24.0", "vendor": "F5", "product": "nginx", "version": "1.24.0", "category": "web_server", "confidence": "high", "evidence": ["Process on the port: nginx 1.24.0"], "process": {"name": "nginx", "path": "/usr/sbin/nginx", "tls_library": "openssl", "tls_library_version": "3.0.13"}}` | What serves the cert (see [above](#device-identification)); `process` only for endpoints on the agent's own host |

**Never read or transmitted:**
- Private keys or key material of any kind
- Anyone's traffic. For device identification the agent makes its own request to `/` and the favicon, and sends only the matching headers, the page title, a hash of the favicon, cookie names (never values) and redirect paths (never query strings).
- Filesystem contents beyond recognized certificate file formats. For PQC readiness and device identification the agent also reads TLS library and server binaries to find their version strings; only the library name, version, path and ML-KEM support are sent.
- Kubernetes secrets other than `kubernetes.io/tls` type (and even those: only the `tls.crt` field, never `tls.key`)

### Inspect before you trust: `-dry-run`

Run any scan with `-dry-run` to print the exact JSON payload that *would* be sent to CertForge — without posting anything:

```bash
certforge-discovery scan -domain example.com -dry-run
certforge-discovery scan -domain example.com -target 10.0.1.0/24 -dry-run | jq .
```

The output is the verbatim request body. You can confirm it contains only the fields listed above before allowing the agent outbound access to CertForge.

## Data residency

certforge-discovery sends certificate metadata only to your configured `certforge_url`. No certificate private keys are ever read or transmitted — the agent only reads the public certificate portion of TLS secrets and cert files.

Your data stays in the region you chose during setup. See [CertForge data residency](https://docs.certgov.app/architecture) for details.

## License

Apache 2.0
