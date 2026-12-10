package fingerprint

// Signatures is the table of recognized products. To add one, append an entry:
//
//   - Proof: only this product does it (its own header, cookie or login path).
//   - Likely: usually it, but something else could be the cause (a default
//     certificate, a Server header an intermediary passed through).
//   - Hint: consistent with it.
//
// The first group in Match is the version. Product names are keys: CertGov
// looks its post-quantum guidance up by them, so don't rename one lightly.
//
// Favicon hashes are Shodan's (see FaviconHash) and come from public lists,
// so they count as Likely at most.
var Signatures = []Signature{
	// ── CDNs ──────────────────────────────────────────────────────────────
	{"Cloudflare", "Cloudflare CDN", CategoryCDN, []Rule{
		{On: "header:CF-RAY", Strength: Proof},
		{On: "header:Server", Match: `^cloudflare`, Strength: Proof},
		{On: "cname", Match: `\.cdn\.cloudflare\.net$`, Strength: Proof},
		{On: "ip", Match: "cloudflare", Strength: Likely},
		{On: "jarm", Match: jarmCloudflare},
	}},
	{"Akamai", "Akamai CDN", CategoryCDN, []Rule{
		{On: "cname", Match: `\.(edgekey|edgesuite|akamaiedge|akamaized|akamai|akamaihd|akadns)(-staging)?\.net$`, Strength: Proof},
		{On: "header:Server", Match: `^AkamaiGHost|^AkamaiNetStorage`, Strength: Proof},
		{On: "header:X-Akamai-Transformed", Strength: Proof},
		{On: "header:X-Akamai-Request-ID", Strength: Proof},
		{On: "header:X-Akamai-Staging", Strength: Proof},
		{On: "header:Akamai-GRN", Strength: Proof},
		{On: "header:Akamai-Cache-Status", Strength: Proof},
		{On: "header:Server-Timing", Match: `\bak_p\b`, Strength: Proof},
		{On: "cookie", Match: `^(ak_bmsc|bm_sz|bm_sv|_abck|AKA_A2)$`, Strength: Likely},
	}},
	{"Amazon", "Amazon CloudFront", CategoryCDN, []Rule{
		{On: "header:X-Amz-Cf-Id", Strength: Proof},
		{On: "header:X-Amz-Cf-Pop", Strength: Proof},
		{On: "header:Server", Match: `^CloudFront$`, Strength: Proof},
		{On: "header:Via", Match: `\.cloudfront\.net \(CloudFront\)`, Strength: Proof},
		{On: "cname", Match: `\.cloudfront\.net$`, Strength: Proof},
		{On: "ip", Match: "cloudfront", Strength: Likely},
		{On: "jarm", Match: jarmCloudFront},
	}},
	{"Fastly", "Fastly CDN", CategoryCDN, []Rule{
		{On: "cname", Match: `\.(fastly|fastlylb|fastly-edge)\.(net|com)$`, Strength: Proof},
		{On: "ip", Match: "fastly", Strength: Likely},
		{On: "header:X-Fastly-Request-ID", Strength: Proof},
		{On: "header:X-Served-By", Match: `^cache-[a-z0-9-]+-[A-Z]{3}`, Strength: Likely},
		{On: "header:X-Timer", Match: `^S\d+\.\d+,VS\d`, Strength: Likely},
		{On: "jarm", Match: jarmFastly},
	}},
	{"Microsoft", "Azure Front Door", CategoryCDN, []Rule{
		{On: "header:X-Azure-Ref", Strength: Proof},
		{On: "header:X-Azure-Ref-OriginShield", Strength: Proof},
		{On: "cname", Match: `\.(azurefd|azureedge|t-msedge|a-msedge)\.net$`, Strength: Proof},
		{On: "header:X-MSEdge-Ref", Strength: Likely},
	}},
	{"Google", "Google Cloud Load Balancing", CategoryLB, []Rule{
		{On: "header:Via", Match: `^1\.1 google$`, Strength: Proof},
		{On: "header:Server", Match: `^(Google Frontend|ghs|gws|ESF|sffe)$`, Strength: Likely},
		{On: "header:X-Cloud-Trace-Context", Strength: Likely},
		{On: "cname", Match: `\.(ghs\.googlehosted|googlehosted)\.com$`, Strength: Likely},
		{On: "cookie", Match: `^GCLB$`, Strength: Proof},
		{On: "jarm", Match: jarmGoogle},
	}},
	{"Imperva", "Imperva Cloud WAF", CategoryCDN, []Rule{
		{On: "cname", Match: `\.(impervadns|incapdns)\.net$`, Strength: Proof},
		{On: "header:X-CDN", Match: `^(Imperva|Incapsula)`, Strength: Proof},
		{On: "header:X-Iinfo", Strength: Proof},
		{On: "cookie", Match: `^(incap_ses_|visid_incap_|nlbi_)`, Strength: Proof},
	}},
	{"Sucuri", "Sucuri CDN", CategoryCDN, []Rule{
		{On: "header:Server", Match: `^Sucuri`, Strength: Proof},
		{On: "header:X-Sucuri-ID", Strength: Proof},
	}},
	{"Bunny", "Bunny CDN", CategoryCDN, []Rule{
		{On: "header:Server", Match: `^BunnyCDN`, Strength: Proof},
		{On: "cname", Match: `\.b-cdn\.net$`, Strength: Proof},
	}},

	// ── Hosted platforms: TLS is the provider's job ───────────────────────
	{"Vercel", "Vercel", CategoryHosting, []Rule{
		{On: "header:X-Vercel-Id", Strength: Proof},
		{On: "header:Server", Match: `^Vercel$`, Strength: Proof},
		{On: "cname", Match: `\.vercel-dns(-\d+)?\.com$`, Strength: Proof},
	}},
	{"Netlify", "Netlify", CategoryHosting, []Rule{
		{On: "header:X-NF-Request-ID", Strength: Proof},
		{On: "header:Server", Match: `^Netlify`, Strength: Proof},
		{On: "cname", Match: `\.netlify\.(app|com)$`, Strength: Proof},
	}},
	{"Salesforce", "Heroku", CategoryHosting, []Rule{
		{On: "cname", Match: `\.(herokudns|herokuapp|herokussl)\.com$`, Strength: Proof},
		{On: "header:Via", Match: `vegur`, Strength: Proof},
	}},
	{"GitHub", "GitHub", CategoryHosting, []Rule{
		{On: "cname", Match: `\.github\.io$`, Strength: Proof},
		{On: "header:Server", Match: `^GitHub\.com$`, Strength: Proof},
	}},
	{"Shopify", "Shopify", CategoryHosting, []Rule{
		{On: "cname", Match: `\.myshopify\.com$`, Strength: Proof},
		{On: "header:X-ShopId", Strength: Proof},
		{On: "header:X-Shopify-Stage", Strength: Proof},
	}},
	{"HubSpot", "HubSpot", CategoryHosting, []Rule{
		{On: "cname", Match: `\.(hubspot|hs-sites|hscoscdn\d*)\.(net|com)$`, Strength: Proof},
		{On: "header:X-HS-Hub-Id", Strength: Proof},
	}},
	{"Salesforce", "Salesforce", CategoryHosting, []Rule{
		{On: "cname", Match: `\.(salesforce|force|siteforce|exacttarget|marketingcloudapps)\.com$`, Strength: Proof},
		{On: "header:Server", Match: `^sfdcedge`, Strength: Proof},
	}},
	{"Zendesk", "Zendesk", CategoryHosting, []Rule{
		{On: "cname", Match: `\.zendesk\.com$`, Strength: Proof},
		{On: "header:X-Zendesk-Origin-Server", Strength: Proof},
	}},
	{"Automattic", "WordPress.com / WP Engine", CategoryHosting, []Rule{
		{On: "cname", Match: `\.(wpengine|wpenginepowered|wordpress)\.com$`, Strength: Proof},
		{On: "header:X-Powered-By", Match: `^WP Engine`, Strength: Proof},
	}},
	{"Squarespace", "Squarespace", CategoryHosting, []Rule{
		{On: "cname", Match: `\.squarespace\.com$`, Strength: Proof},
		{On: "header:Server", Match: `^Squarespace`, Strength: Proof},
	}},
	{"Microsoft", "Azure App Service", CategoryHosting, []Rule{
		{On: "cname", Match: `\.azurewebsites\.net$`, Strength: Proof},
		{On: "cookie", Match: `^ARRAffinity(SameSite)?$`, Strength: Likely},
	}},
	{"Microsoft", "Microsoft 365", CategoryHosting, []Rule{
		{On: "cname", Match: `\.(outlook|office365|office|lync|sharepoint)\.com$`, Strength: Proof},
		{On: "header:X-FEServer", Match: `^[A-Z0-9]{8,}`, Strength: Hint},
	}},
	{"Amazon", "Amazon API Gateway", CategoryHosting, []Rule{
		{On: "cname", Match: `\.execute-api\.[a-z0-9-]+\.amazonaws\.com$`, Strength: Proof},
		{On: "header:X-Amz-Apigw-Id", Strength: Likely},
		{On: "header:Apigw-Requestid", Strength: Likely},
	}},
	{"Amazon", "Amazon S3", CategoryHosting, []Rule{
		{On: "header:Server", Match: `^AmazonS3$`, Strength: Likely},
		{On: "cname", Match: `\.s3[.-][a-z0-9.-]*amazonaws\.com$`, Strength: Proof},
	}},

	// ── Load balancers and ADCs ───────────────────────────────────────────
	{"Amazon", "AWS Elastic Load Balancing", CategoryLB, []Rule{
		{On: "cname", Match: `\.elb(\.[a-z0-9-]+)?\.amazonaws\.com(\.cn)?$`, Strength: Proof},
		{On: "header:Server", Match: `^awselb/`, Strength: Proof},
		{On: "cookie", Match: `^AWS(ALB|ALBCORS|ALBAPP-\d+|ELB|ELBCORS|ALBTG)$`, Strength: Proof},
	}},
	{"Microsoft", "Azure Application Gateway", CategoryLB, []Rule{
		{On: "header:Server", Match: `^Microsoft-Azure-Application-Gateway`, Strength: Proof},
		{On: "cookie", Match: `^ApplicationGatewayAffinity(CORS)?$`, Strength: Proof},
	}},
	{"F5", "F5 BIG-IP", CategoryLB, []Rule{
		{On: "header:Server", Match: `^Big-?IP`, Strength: Proof},
		{On: "cookie", Match: `^BIGipServer`, Strength: Proof},
		{On: "cookie", Match: `^(MRHSession|LastMRH_Session|F5_ST|F5_HT_shrinked|F5_fullWT)$`, Strength: Proof},
		{On: "cookie", Match: `^TS[0-9a-f]{8}$|^TS[0-9a-f]{6}_\d+$`, Strength: Likely},
		{On: "location", Match: `/my\.(policy|logon\.php3)|/vdesk/hangup\.php3|/tmui/`, Strength: Proof},
		{On: "title", Match: `BIG-IP(®|&reg;)?`, Strength: Proof},
		{On: "cert.subject", Match: `CN=localhost\.localdomain.*O=MyCompany|O=MyCompany.*CN=localhost\.localdomain`, Strength: Likely},
		{On: "cert.issuer", Match: `OU=F5\b|O=F5 (Networks|,? ?Inc)`, Strength: Likely},
		{On: "favicon", Match: "-335242539 878647854", Strength: Likely},
	}},
	{"Citrix", "Citrix NetScaler ADC", CategoryLB, []Rule{
		{On: "cookie", Match: `^(NSC_|citrix_ns_id|ns_af=|pwcount$)`, Strength: Proof},
		{On: "header:Via", Match: `NS-CACHE`, Strength: Proof},
		{On: "header:Server", Match: `^NetScaler|^NS-`, Strength: Proof},
		{On: "header:Cneonction", Strength: Likely},
		{On: "header:nnCoection", Strength: Likely},
		{On: "location", Match: `^(https?://[^/]+)?/(vpn/(index|tmindex)\.html|logon/LogonPoint/)`, Strength: Proof},
		{On: "title", Match: `^(NetScaler|Citrix) (Gateway|ADC|AAA)`, Strength: Proof},
		{On: "cert.subject", Match: `CN=ns(root|vpx|mpx)\b|O=Citrix ANG`, Strength: Likely},
		{On: "cert.issuer", Match: `O=Citrix ANG`, Strength: Likely},
	}},
	{"A10 Networks", "A10 Thunder ADC", CategoryLB, []Rule{
		{On: "cookie", Match: `^sto-id-`, Strength: Likely},
		{On: "cert.issuer", Match: `O=A10 Networks`, Strength: Likely},
	}},
	{"Progress", "Kemp LoadMaster", CategoryLB, []Rule{
		{On: "cert.issuer", Match: `O=Kemp Technologies`, Strength: Likely},
		{On: "title", Match: `LoadMaster`, Strength: Likely},
	}},
	{"Broadcom", "VMware Avi Load Balancer", CategoryLB, []Rule{
		{On: "title", Match: `^(Avi Vantage|NSX Advanced Load Balancer)`, Strength: Proof},
		{On: "cookie", Match: `^AVI_COOKIE`, Strength: Likely},
	}},
	{"Barracuda", "Barracuda WAF", CategoryLB, []Rule{
		{On: "cookie", Match: `^(BNI__BARRACUDA_LB_COOKIE|barra_counter_session|BNES_)`, Strength: Proof},
		{On: "header:Server", Match: `^BarracudaHTTP`, Strength: Proof},
		{On: "cert.issuer", Match: `O=Barracuda Networks`, Strength: Likely},
		{On: "favicon", Match: "1436966696", Strength: Likely},
	}},
	{"Fortinet", "FortiWeb", CategoryLB, []Rule{
		{On: "cookie", Match: `^(cookiesession1|FORTIWAFSID)$`, Strength: Proof},
		{On: "cert.subject", Match: `CN=FortiWeb|OU=FortiWeb`, Strength: Likely},
	}},
	{"Fortinet", "FortiADC", CategoryLB, []Rule{
		{On: "cookie", Match: `^FortiADC`, Strength: Proof},
		{On: "cert.subject", Match: `CN=FortiADC|OU=FortiADC`, Strength: Likely},
	}},

	// ── Firewalls and VPN gateways ────────────────────────────────────────
	{"Fortinet", "FortiGate", CategoryFirewall, []Rule{
		{On: "location", Match: `^(https?://[^/]+)?/remote/login`, Strength: Proof},
		{On: "cookie", Match: `^(SVPNCOOKIE|SVPNNETWORKCOOKIE|APSCOOKIE_)`, Strength: Proof},
		{On: "title", Match: `^FortiGate`, Strength: Proof},
		{On: "header:Server", Match: `^x{8}-x{5}$`, Strength: Proof},
		{On: "cert.subject", Match: `CN=(FGT|FG|FGVM|FWF)[0-9A-Z]{8,}|OU=FortiGate`, Strength: Likely},
		{On: "cert.issuer", Match: `OU=FortiGate|CN=(FGT|FG|FGVM)[0-9A-Z]{8,}|CN=Fortinet_CA`, Strength: Likely},
		{On: "cert.issuer", Match: `O=Fortinet`, Strength: Hint},
		{On: "favicon", Match: "945408572", Strength: Likely},
	}},
	{"Palo Alto Networks", "Palo Alto PAN-OS", CategoryFirewall, []Rule{
		{On: "location", Match: `/global-protect/|/php/login\.php`, Strength: Proof},
		{On: "title", Match: `^GlobalProtect Portal|^Palo Alto Networks`, Strength: Proof},
		{On: "header:Server", Match: `^PanWeb Server`, Strength: Proof},
		{On: "cert.issuer", Match: `O=Palo Alto Networks`, Strength: Likely},
		{On: "cert.subject", Match: `O=Palo Alto Networks`, Strength: Likely},
		{On: "favicon", Match: "602431586 -318947884", Strength: Likely},
	}},
	{"Cisco", "Cisco ASA / Secure Firewall", CategoryFirewall, []Rule{
		{On: "location", Match: `/\+CSCOE\+/|/\+webvpn\+/`, Strength: Proof},
		{On: "cookie", Match: `^webvpn(login|context|lang|_portal|_as|LoginTest|aac)?$`, Strength: Proof},
		{On: "header:X-ASA-Version", Match: `([\d.()]+)`, Strength: Proof},
		{On: "cert.subject", Match: `CN=ASA Temporary Self Signed Certificate`, Strength: Proof},
		{On: "header:Server", Match: `^Adaptive Security Appliance HTTP`, Strength: Proof},
	}},
	{"SonicWall", "SonicWall", CategoryFirewall, []Rule{
		{On: "header:Server", Match: `^SonicWALL`, Strength: Proof},
		{On: "title", Match: `SonicWall\b.*(Authentication|Virtual Office)|^(DELL )?SonicWALL`, Strength: Likely},
		{On: "location", Match: `/(sonicui|cgi-bin/welcome)`, Strength: Likely},
		{On: "cert.issuer", Match: `O=(HTTPS Management Certificate for SonicWALL|SonicWall)`, Strength: Likely},
		{On: "favicon", Match: "631108382 363324987", Strength: Likely},
	}},
	{"Sophos", "Sophos Firewall", CategoryFirewall, []Rule{
		{On: "cert.issuer", Match: `O=Sophos|CN=Sophos|CN=SophosApplianceCertificate`, Strength: Likely},
		{On: "cert.subject", Match: `CN=(SophosApplianceCertificate|Appliance_Certificate_)|O=Sophos`, Strength: Likely},
		{On: "title", Match: `^Sophos|Sophos (Firewall|User Portal|VPN Portal)`, Strength: Likely},
		{On: "location", Match: `/userportal/webpages/|/webconsole/webpages/`, Strength: Proof},
		{On: "favicon", Match: "1601194732 1045696447", Strength: Likely},
	}},
	{"Check Point", "Check Point Gateway", CategoryFirewall, []Rule{
		{On: "header:Server", Match: `^Check Point SVN foundation|^CPWS`, Strength: Proof},
		{On: "location", Match: `/sslvpn/Login/Login|/clients/MacOS`, Strength: Proof},
		{On: "title", Match: `^Check Point (Mobile|SSL Network)|^Gaia$`, Strength: Likely},
		{On: "favicon", Match: "794809961 -1822098181", Strength: Likely},
	}},
	{"Ivanti", "Ivanti Connect Secure", CategoryFirewall, []Rule{
		{On: "location", Match: `/dana-na/`, Strength: Proof},
		{On: "cookie", Match: `^(DSSIGNIN|DSBrowserID|DSSignInURL|DSIVS|DSLastAccess)`, Strength: Proof},
		{On: "title", Match: `^(Ivanti|Pulse) Connect Secure`, Strength: Proof},
	}},
	{"WatchGuard", "WatchGuard Firebox", CategoryFirewall, []Rule{
		{On: "cookie", Match: `^wg_portald_session_id`, Strength: Proof},
		{On: "title", Match: `^Fireware|WatchGuard Access Portal`, Strength: Proof},
		{On: "cert.issuer", Match: `O=WatchGuard|CN=Fireware web CA`, Strength: Likely},
		{On: "favicon", Match: "-569941107 15831193", Strength: Likely},
	}},
	{"Juniper", "Juniper SRX", CategoryFirewall, []Rule{
		{On: "title", Match: `Juniper Web Device Manager`, Strength: Proof},
		{On: "location", Match: `/dynamic-vpn`, Strength: Proof},
		{On: "favicon", Match: "2141724739", Strength: Likely},
	}},
	{"Stormshield", "Stormshield Network Security", CategoryFirewall, []Rule{
		{On: "cert.issuer", Match: `O=(NETASQ|Stormshield)`, Strength: Likely},
		{On: "favicon", Match: "-1929912510", Strength: Likely},
	}},
	{"Zyxel", "Zyxel Firewall", CategoryFirewall, []Rule{
		{On: "title", Match: `^(ZyWALL|USG|ATP|VPN)\d+`, Strength: Likely},
		{On: "favicon", Match: "-440644339 -484708885", Strength: Likely},
	}},
	{"Netgate", "pfSense", CategoryFirewall, []Rule{
		{On: "cert.issuer", Match: `O=pfSense`, Strength: Proof},
		{On: "title", Match: `pfSense`, Strength: Proof},
		{On: "favicon", Match: "1405460984 1015545776", Strength: Likely},
	}},
	{"Deciso", "OPNsense", CategoryFirewall, []Rule{
		{On: "header:Server", Match: `^OPNsense`, Strength: Proof},
		{On: "title", Match: `OPNsense`, Strength: Proof},
		{On: "cert.issuer", Match: `O=OPNsense`, Strength: Proof},
		{On: "favicon", Match: "-1148190371", Strength: Likely},
	}},
	{"OpenVPN", "OpenVPN Access Server", CategoryFirewall, []Rule{
		{On: "header:Server", Match: `^OpenVPN-AS`, Strength: Proof},
		{On: "cookie", Match: `^openvpn_sess_`, Strength: Proof},
		{On: "cert.issuer", Match: `CN=OpenVPN Web CA`, Strength: Proof},
		{On: "favicon", Match: "396533629", Strength: Likely},
	}},

	// ── Appliances and management consoles ────────────────────────────────
	{"Broadcom", "VMware ESXi / vCenter", CategoryAppliance, []Rule{
		{On: "cert.issuer", Match: `O=VMware|OU=VMware|DC=vsphere`, Strength: Likely},
		{On: "title", Match: `^(VMware ESXi|.*vSphere|ID_VC_Welcome)`, Strength: Proof},
		{On: "location", Match: `/ui/?$|/vsphere-client`, Strength: Hint},
	}},
	{"Broadcom", "VMware Horizon", CategoryAppliance, []Rule{
		{On: "title", Match: `^VMware Horizon|^Omnissa Horizon`, Strength: Proof},
		{On: "location", Match: `/portal/webclient`, Strength: Likely},
		{On: "favicon", Match: "-1255992602 1895360511 -991123252", Strength: Likely},
	}},
	{"Proxmox", "Proxmox VE", CategoryAppliance, []Rule{
		{On: "header:Server", Match: `^pve-api-daemon`, Strength: Proof},
		{On: "cert.issuer", Match: `Proxmox Virtual Environment|PVE Cluster Manager CA`, Strength: Proof},
		{On: "title", Match: `Proxmox Virtual Environment`, Strength: Proof},
		{On: "favicon", Match: "213144638", Strength: Likely},
	}},
	{"Dell", "Dell iDRAC", CategoryAppliance, []Rule{
		{On: "title", Match: `iDRAC(\d*)`, Strength: Proof},
		{On: "cert.subject", Match: `CN=idrac|OU=Remote Access Group`, Strength: Likely},
		{On: "location", Match: `/restgui/start\.html|/start\.html$`, Strength: Likely},
	}},
	{"HPE", "HPE iLO", CategoryAppliance, []Rule{
		{On: "header:Server", Match: `^HPE?-iLO-Server(?:/([\d.]+))?`, Strength: Proof},
		{On: "title", Match: `^(HPE? )?(Integrated Lights-Out|iLO)`, Strength: Proof},
		{On: "cert.issuer", Match: `CN=Default Issuer \(Do not trust\)`, Strength: Likely},
		{On: "favicon", Match: "2059618623", Strength: Likely},
	}},
	{"Supermicro", "Supermicro IPMI", CategoryAppliance, []Rule{
		{On: "cert.issuer", Match: `O=Super ?Micro`, Strength: Likely},
		{On: "favicon", Match: "1410610129", Strength: Likely},
	}},
	{"Synology", "Synology DSM", CategoryAppliance, []Rule{
		{On: "cert.issuer", Match: `O=Synology`, Strength: Likely},
		{On: "title", Match: `Synology|DiskStation`, Strength: Likely},
		{On: "favicon", Match: "149371702 1235070469", Strength: Likely},
	}},
	{"QNAP", "QNAP NAS", CategoryAppliance, []Rule{
		{On: "cert.issuer", Match: `O=QNAP`, Strength: Likely},
		{On: "title", Match: `QNAP`, Strength: Likely},
		{On: "favicon", Match: "-1041180225", Strength: Likely},
	}},
	{"Ubiquiti", "Ubiquiti UniFi", CategoryAppliance, []Rule{
		{On: "cert.subject", Match: `CN=(UniFi|unifi\.local)|O=Ubiquiti`, Strength: Likely},
		{On: "title", Match: `^UniFi`, Strength: Likely},
		{On: "favicon", Match: "768816037 -1446794564 -1677255344", Strength: Likely},
	}},
	{"MikroTik", "MikroTik RouterOS", CategoryAppliance, []Rule{
		{On: "title", Match: `RouterOS( v[\d.]+)?`, Strength: Proof},
		{On: "cert.issuer", Match: `O=MikroTik`, Strength: Likely},
	}},
	{"Cisco", "Cisco IOS", CategoryAppliance, []Rule{
		{On: "header:Server", Match: `^cisco-IOS`, Strength: Proof},
		{On: "cert.issuer", Match: `CN=IOS-Self-Signed-Certificate`, Strength: Proof},
	}},
	{"HP", "HP Printer", CategoryAppliance, []Rule{
		{On: "header:Server", Match: `^HP HTTP Server`, Strength: Proof},
		{On: "cert.issuer", Match: `O=HP.*CN=HP[0-9A-F]{6}|CN=HP[0-9A-F]{6}.*O=HP`, Strength: Likely},
		{On: "favicon", Match: "905744673 -2144363468", Strength: Likely},
	}},

	// ── Reverse proxies, ingress and gateways ─────────────────────────────
	{"Kubernetes", "ingress-nginx", CategoryProxy, []Rule{
		{On: "cert.subject", Match: `CN=Kubernetes Ingress Controller Fake Certificate`, Strength: Proof},
		{On: "process", Match: `^nginx-ingress`, Strength: Proof},
	}},
	{"Istio", "Istio Gateway (Envoy)", CategoryProxy, []Rule{
		{On: "header:Server", Match: `^istio-envoy`, Strength: Proof},
	}},
	{"Envoy", "Envoy", CategoryProxy, []Rule{
		{On: "process", Match: `^envoy$`, Strength: Proof},
		{On: "header:Server", Match: `^envoy$`, Strength: Likely},
		{On: "header:X-Envoy-Upstream-Service-Time", Strength: Likely},
	}},
	{"HAProxy", "HAProxy", CategoryProxy, []Rule{
		{On: "process", Match: `^haproxy`, Strength: Proof},
		{On: "header:Server", Match: `^haproxy(?:/([\d.]+))?`, Strength: Likely},
		{On: "title", Match: `Statistics Report for HAProxy`, Strength: Proof},
	}},
	{"Traefik", "Traefik", CategoryProxy, []Rule{
		{On: "process", Match: `^traefik`, Strength: Proof},
		{On: "cert.subject", Match: `CN=TRAEFIK DEFAULT CERT`, Strength: Proof},
	}},
	{"Kong", "Kong Gateway", CategoryProxy, []Rule{
		{On: "header:Server", Match: `^kong/([\d.]+)`, Strength: Proof},
		{On: "header:Via", Match: `\bkong/([\d.]+)`, Strength: Proof},
		{On: "header:X-Kong-Proxy-Latency", Strength: Proof},
		{On: "header:X-Kong-Request-Id", Strength: Proof},
	}},
	{"Varnish", "Varnish", CategoryProxy, []Rule{
		{On: "header:X-Varnish", Strength: Likely},
		{On: "header:Via", Match: `\bvarnish\b`, Strength: Likely},
	}},
	{"Squid", "Squid", CategoryProxy, []Rule{
		{On: "process", Match: `^squid`, Strength: Proof},
		{On: "header:Server", Match: `^squid(?:/([\d.]+))?`, Strength: Likely},
	}},
	{"Apache", "Apache Traffic Server", CategoryProxy, []Rule{
		{On: "header:Server", Match: `^ATS(?:/([\d.]+))?`, Strength: Likely},
		{On: "header:Via", Match: `ApacheTrafficServer(?:/([\d.]+))?`, Strength: Likely},
	}},

	// ── Web servers ───────────────────────────────────────────────────────
	{"Microsoft", "Microsoft IIS", CategoryWeb, []Rule{
		{On: "process", Match: `^(iis|w3wp|inetinfo)$`, Strength: Proof},
		{On: "header:Server", Match: `^Microsoft-IIS(?:/([\d.]+))?`, Strength: Likely},
		{On: "header:X-AspNet-Version", Strength: Likely},
		{On: "header:X-Powered-By", Match: `^ASP\.NET`, Strength: Likely},
		{On: "title", Match: `^IIS(?: Windows( Server)?|\d)`, Strength: Likely},
		{On: "favicon", Match: "-1414475558", Strength: Likely},
	}},
	{"Microsoft", "Windows HTTP.sys service", CategoryWeb, []Rule{
		{On: "process", Match: `^http\.sys$`, Strength: Proof},
		{On: "header:Server", Match: `^Microsoft-HTTPAPI(?:/([\d.]+))?`, Strength: Likely},
	}},
	{"OpenResty", "OpenResty", CategoryWeb, []Rule{
		{On: "process", Match: `^openresty`, Strength: Proof},
		{On: "header:Server", Match: `^openresty(?:/([\d.]+))?`, Strength: Likely},
	}},
	{"F5", "nginx", CategoryWeb, []Rule{
		{On: "process", Match: `^nginx$`, Strength: Proof},
		{On: "header:Server", Match: `^nginx(?:/([\d.]+))?`, Strength: Likely},
		{On: "title", Match: `^Welcome to nginx`, Strength: Likely},
	}},
	{"Apache", "Apache httpd", CategoryWeb, []Rule{
		{On: "process", Match: `^(apache2|httpd)`, Strength: Proof},
		{On: "header:Server", Match: `^Apache(?:/([\d.]+))?(?:$| |\()`, Strength: Likely},
		{On: "title", Match: `^Apache2 .*Default Page`, Strength: Likely},
	}},
	{"Caddy", "Caddy", CategoryWeb, []Rule{
		{On: "process", Match: `^caddy`, Strength: Proof},
		{On: "header:Server", Match: `^Caddy`, Strength: Likely},
		{On: "header:Via", Match: `\bCaddy$`, Strength: Likely},
		{On: "cert.issuer", Match: `CN=Caddy Local Authority`, Strength: Proof},
	}},
	{"LiteSpeed", "LiteSpeed", CategoryWeb, []Rule{
		{On: "process", Match: `^(litespeed|lshttpd|openlitespeed)`, Strength: Proof},
		{On: "header:Server", Match: `^(?:Open)?LiteSpeed`, Strength: Likely},
		{On: "header:X-LiteSpeed-Cache", Strength: Likely},
	}},
	{"lighttpd", "lighttpd", CategoryWeb, []Rule{
		{On: "process", Match: `^lighttpd`, Strength: Proof},
		{On: "header:Server", Match: `^lighttpd(?:/([\d.]+))?`, Strength: Likely},
	}},
	{"IBM", "IBM HTTP Server", CategoryWeb, []Rule{
		{On: "header:Server", Match: `^IBM_HTTP_Server(?:/([\d.]+))?`, Strength: Likely},
	}},

	// ── Application servers ───────────────────────────────────────────────
	{"Apache", "Apache Tomcat", CategoryApp, []Rule{
		{On: "process", Match: `^tomcat`, Strength: Proof},
		{On: "header:Server", Match: `^Apache-Coyote|^Apache Tomcat(?:/([\d.]+))?`, Strength: Likely},
		{On: "title", Match: `^Apache Tomcat(?:/([\d.]+))?`, Strength: Likely},
		{On: "favicon", Match: "-297069493", Strength: Likely},
	}},
	{"Eclipse", "Jetty", CategoryApp, []Rule{
		{On: "process", Match: `^jetty`, Strength: Proof},
		{On: "header:Server", Match: `^Jetty(?:\(([\d.]+))?`, Strength: Likely},
	}},
	{"Oracle", "Oracle WebLogic", CategoryApp, []Rule{
		{On: "process", Match: `^weblogic`, Strength: Proof},
		{On: "header:Server", Match: `^WebLogic(?: Server ([\d.]+))?`, Strength: Likely},
		{On: "header:X-WebLogic-Request-ClusterInfo", Strength: Proof},
		{On: "cert.issuer", Match: `CN=CertGenCA`, Strength: Likely},
	}},
	{"Red Hat", "JBoss / WildFly", CategoryApp, []Rule{
		{On: "process", Match: `^wildfly`, Strength: Proof},
		{On: "header:Server", Match: `^(?:WildFly|JBoss-EAP)(?:/(\d[\d.]*))?`, Strength: Likely},
		{On: "header:X-Powered-By", Match: `^(Undertow|JBoss)`, Strength: Likely},
		{On: "title", Match: `^Welcome to (JBoss|WildFly)`, Strength: Likely},
		{On: "favicon", Match: "937999361 -656811182 -1666561833", Strength: Likely},
	}},
	{"IBM", "IBM WebSphere", CategoryApp, []Rule{
		{On: "process", Match: `^websphere`, Strength: Proof},
		{On: "header:Server", Match: `^WebSphere Application Server(?:/([\d.]+))?`, Strength: Likely},
		{On: "header:X-Powered-By", Match: `^Servlet/[\d.]+.*WebSphere`, Strength: Likely},
		{On: "cert.issuer", Match: `O=IBM.*OU=Root Certificate|OU=Root Certificate.*O=IBM`, Strength: Likely},
	}},
	{"SAP", "SAP NetWeaver", CategoryApp, []Rule{
		{On: "header:Server", Match: `^SAP NetWeaver Application Server(?: ([\d.]+))?`, Strength: Likely},
		{On: "cookie", Match: `^(sap-usercontext|saplb_)`, Strength: Proof},
		{On: "favicon", Match: "-266008933", Strength: Likely},
	}},
	{"Microsoft", "ASP.NET Core Kestrel", CategoryApp, []Rule{
		{On: "process", Match: `^dotnet`, Strength: Proof},
		{On: "header:Server", Match: `^Kestrel`, Strength: Likely},
	}},
	{"OpenJS", "Node.js", CategoryApp, []Rule{
		{On: "process", Match: `^node(js)?$`, Strength: Proof},
		{On: "header:X-Powered-By", Match: `^(Express|Next\.js)`, Strength: Likely},
	}},
	{"Python", "Python app server", CategoryApp, []Rule{
		{On: "process", Match: `^(python[\d.]*|gunicorn|uvicorn|uwsgi)`, Strength: Proof},
		{On: "header:Server", Match: `^(?:gunicorn|uvicorn|Werkzeug|hypercorn|waitress|WSGIServer|TornadoServer|SimpleHTTP)(?:/([\d.]+))?`, Strength: Likely},
	}},
	{"Java", "Java application", CategoryApp, []Rule{
		{On: "process", Match: `^java$`, Strength: Proof},
	}},
	{"Microsoft", "Microsoft Exchange", CategoryApp, []Rule{
		{On: "header:X-OWA-Version", Match: `([\d.]+)`, Strength: Proof},
		{On: "location", Match: `/owa/(auth|$)|/owa/?$`, Strength: Likely},
		{On: "title", Match: `^Outlook( Web App)?$`, Strength: Likely},
		{On: "favicon", Match: "1768726119 442749392 1356662359", Strength: Likely},
	}},

	// ── Applications that often terminate TLS themselves ──────────────────
	{"Jenkins", "Jenkins", CategoryApp, []Rule{
		{On: "header:X-Jenkins", Match: `([\d.]+)`, Strength: Proof},
		{On: "favicon", Match: "81586312", Strength: Likely},
	}},
	{"Grafana", "Grafana", CategoryApp, []Rule{
		{On: "process", Match: `^grafana`, Strength: Proof},
		{On: "cookie", Match: `^grafana_session`, Strength: Proof},
		{On: "title", Match: `^Grafana$`, Strength: Likely},
	}},
	{"HashiCorp", "HashiCorp Vault", CategoryApp, []Rule{
		{On: "process", Match: `^(vault|bao)$`, Strength: Proof},
		{On: "title", Match: `^(Vault|OpenBao)$`, Strength: Likely},
	}},
}

// partOf lists products that are built into another one, so finding both does
// not mean there is a second server behind it.
var partOf = map[string]string{
	"Varnish": "Fastly CDN",
}
