package probe

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// hdrs is a case-insensitive lookup over an ordered header list.
type hdrs []Header

func (h hdrs) get(name string) string {
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			return x.Value
		}
	}
	return ""
}

func (h hdrs) has(name string) bool {
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			return true
		}
	}
	return false
}

func (h hdrs) all(name string) []string {
	var out []string
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			out = append(out, x.Value)
		}
	}
	return out
}

func (h hdrs) hasPrefix(prefix string) bool {
	prefix = strings.ToLower(prefix)
	for _, x := range h {
		if strings.HasPrefix(strings.ToLower(x.Name), prefix) {
			return true
		}
	}
	return false
}

type vendorRule struct {
	name string
	edge bool // CDN / edge proxy (vs hosting platform or origin server)
	test func(h hdrs, server string) string
}

func contains(s, sub string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(sub)) }

// Ordered by how "outer" the layer usually is; first edge match becomes CDN.
var vendorRules = []vendorRule{
	{"Cloudflare", true, func(h hdrs, s string) string {
		switch {
		case h.has("cf-ray"):
			return "cf-ray header"
		case strings.EqualFold(s, "cloudflare"):
			return "server: cloudflare"
		case h.has("cf-cache-status"):
			return "cf-cache-status header"
		}
		return ""
	}},
	{"Amazon CloudFront", true, func(h hdrs, s string) string {
		switch {
		case h.has("x-amz-cf-id"):
			return "x-amz-cf-id header"
		case h.has("x-amz-cf-pop"):
			return "x-amz-cf-pop header"
		case contains(h.get("via"), "cloudfront"):
			return "via: CloudFront"
		case contains(h.get("x-cache"), "cloudfront"):
			return "x-cache: cloudfront"
		case strings.EqualFold(s, "CloudFront"):
			return "server: CloudFront"
		}
		return ""
	}},
	{"Akamai", true, func(h hdrs, s string) string {
		switch {
		case contains(s, "akamai"):
			return "server: " + s
		case h.has("akamai-grn"):
			return "akamai-grn header"
		case h.hasPrefix("x-akamai-"):
			return "x-akamai-* header"
		case h.has("akamai-cache-status"):
			return "akamai-cache-status header"
		}
		return ""
	}},
	{"Fastly", true, func(h hdrs, s string) string {
		switch {
		case h.has("x-fastly-request-id"):
			return "x-fastly-request-id header"
		case h.has("fastly-restarts"):
			return "fastly-restarts header"
		case strings.HasPrefix(h.get("x-served-by"), "cache-"):
			return "x-served-by: cache-*"
		case strings.EqualFold(s, "Fastly"):
			return "server: Fastly"
		}
		return ""
	}},
	{"Azure Front Door", true, func(h hdrs, s string) string {
		if h.has("x-azure-ref") {
			return "x-azure-ref header"
		}
		if h.has("x-fd-int-roxy-purgeid") {
			return "x-fd-* header"
		}
		return ""
	}},
	{"Imperva", true, func(h hdrs, s string) string {
		if h.has("x-iinfo") {
			return "x-iinfo header"
		}
		if contains(h.get("x-cdn"), "imperva") || contains(h.get("x-cdn"), "incapsula") {
			return "x-cdn: " + h.get("x-cdn")
		}
		return ""
	}},
	{"Sucuri", true, func(h hdrs, s string) string {
		if h.has("x-sucuri-id") {
			return "x-sucuri-id header"
		}
		if contains(s, "sucuri") {
			return "server: " + s
		}
		return ""
	}},
	{"Bunny CDN", true, func(h hdrs, s string) string {
		if contains(s, "bunnycdn") {
			return "server: " + s
		}
		if h.has("cdn-pullzone") {
			return "cdn-pullzone header"
		}
		return ""
	}},
	{"Edgio / Edgecast", true, func(h hdrs, s string) string {
		if strings.HasPrefix(s, "ECAcc") || strings.HasPrefix(s, "ECS ") || strings.HasPrefix(s, "ECD ") {
			return "server: " + s
		}
		if h.has("x-ec-custom-error") {
			return "x-ec-* header"
		}
		return ""
	}},
	{"KeyCDN", true, func(h hdrs, s string) string {
		if contains(s, "keycdn") {
			return "server: " + s
		}
		return ""
	}},
	{"Google Cloud", true, func(h hdrs, s string) string {
		switch {
		case contains(h.get("via"), "google"):
			return "via: " + h.get("via")
		case s == "gws" || s == "ESF" || s == "Google Frontend" || s == "GSE":
			return "server: " + s
		}
		return ""
	}},
	{"Vercel", true, func(h hdrs, s string) string {
		if h.has("x-vercel-id") {
			return "x-vercel-id header"
		}
		if strings.EqualFold(s, "Vercel") {
			return "server: Vercel"
		}
		return ""
	}},
	{"Netlify", true, func(h hdrs, s string) string {
		if h.has("x-nf-request-id") {
			return "x-nf-request-id header"
		}
		if strings.EqualFold(s, "Netlify") {
			return "server: Netlify"
		}
		return ""
	}},
	{"Varnish", true, func(h hdrs, s string) string {
		if h.has("x-varnish") || contains(h.get("via"), "varnish") {
			return "varnish header"
		}
		return ""
	}},
	// Bot-protection layers (often behind a CDN; never the primary CDN when one matched)
	{"DataDome", false, func(h hdrs, s string) string {
		if h.has("x-datadome") || h.has("x-dd-b") || h.has("x-datadome-cid") {
			return "x-datadome header"
		}
		for _, c := range h.all("set-cookie") {
			if strings.HasPrefix(c, "datadome=") {
				return "datadome cookie"
			}
		}
		return ""
	}},
	{"HUMAN/PerimeterX", false, func(h hdrs, s string) string {
		for _, c := range h.all("set-cookie") {
			if strings.HasPrefix(c, "_px") {
				return "_px cookie"
			}
		}
		return ""
	}},
	// Platforms / origins (not treated as the primary CDN unless nothing else matched)
	{"AWS ELB/ALB", false, func(h hdrs, s string) string {
		if strings.HasPrefix(s, "awselb") {
			return "server: " + s
		}
		return ""
	}},
	{"AWS S3", false, func(h hdrs, s string) string {
		if s == "AmazonS3" || h.has("x-amz-request-id") && h.has("x-amz-id-2") {
			return "S3 headers"
		}
		return ""
	}},
	{"AWS API Gateway", false, func(h hdrs, s string) string {
		if h.has("x-amz-apigw-id") || h.has("x-amzn-requestid") {
			return "x-amzn-* header"
		}
		return ""
	}},
	{"Cloudflare Workers/Pages", false, func(h hdrs, s string) string {
		if h.has("cf-worker") {
			return "cf-worker header"
		}
		return ""
	}},
	{"GitHub Pages", false, func(h hdrs, s string) string {
		if s == "GitHub.com" || h.has("x-github-request-id") {
			return "GitHub headers"
		}
		return ""
	}},
	{"Heroku", false, func(h hdrs, s string) string {
		if contains(h.get("via"), "vegur") || s == "Heroku" {
			return "via: vegur"
		}
		return ""
	}},
	{"Fly.io", false, func(h hdrs, s string) string {
		if h.has("fly-request-id") || strings.HasPrefix(s, "Fly/") {
			return "fly-request-id"
		}
		return ""
	}},
	{"Render", false, func(h hdrs, s string) string {
		if h.has("rndr-id") || h.has("x-render-origin-server") {
			return "render headers"
		}
		return ""
	}},
	{"Shopify", false, func(h hdrs, s string) string {
		if h.has("x-shopid") || h.has("x-shopify-stage") {
			return "x-shopid header"
		}
		return ""
	}},
	{"Azure", false, func(h hdrs, s string) string {
		if h.has("x-ms-request-id") || strings.HasPrefix(s, "Windows-Azure") {
			return "x-ms-request-id"
		}
		return ""
	}},
	{"Wix", false, func(h hdrs, s string) string {
		if h.has("x-wix-request-id") {
			return "x-wix-request-id"
		}
		return ""
	}},
}

var originServers = []struct{ match, name string }{
	{"nginx", "nginx"}, {"openresty", "OpenResty"}, {"apache", "Apache"}, {"microsoft-iis", "IIS"},
	{"litespeed", "LiteSpeed"}, {"caddy", "Caddy"}, {"envoy", "Envoy"}, {"gunicorn", "Gunicorn"},
	{"uvicorn", "Uvicorn"}, {"kestrel", "Kestrel"}, {"jetty", "Jetty"}, {"tomcat", "Tomcat"},
	{"cowboy", "Cowboy"}, {"traefik", "Traefik"}, {"lighttpd", "lighttpd"}, {"tengine", "Tengine"},
}

// Detect analyses response status, headers and body for CDN, edge location,
// cache state, blocks and noteworthy headers.
func Detect(status int, headers []Header, body string, remoteIP string) Detection {
	h := hdrs(headers)
	d := Detection{Server: h.get("server")}

	for _, r := range vendorRules {
		if ev := r.test(h, d.Server); ev != "" {
			d.Stack = append(d.Stack, r.name)
			if d.CDN == "" && r.edge {
				d.CDN = r.name
				d.Evidence = append(d.Evidence, ev)
			} else if r.name == d.CDN {
				d.Evidence = append(d.Evidence, ev)
			}
		}
	}
	if d.CDN == "" && remoteIP != "" && IsCloudflareIP(remoteIP) {
		d.CDN = "Cloudflare"
		d.Stack = append([]string{"Cloudflare"}, d.Stack...)
		d.Evidence = append(d.Evidence, "remote IP in Cloudflare range")
	}
	if d.CDN == "" && len(d.Stack) > 0 {
		d.CDN = d.Stack[0]
	}
	for _, o := range originServers {
		if contains(d.Server, o.match) {
			d.Stack = append(d.Stack, o.name)
			break
		}
	}

	// Edge location / ids.
	if ray := h.get("cf-ray"); ray != "" {
		d.RayID = ray
		if i := strings.LastIndexByte(ray, '-'); i > 0 {
			d.Colo = strings.ToUpper(ray[i+1:])
		}
	}
	if pop := h.get("x-amz-cf-pop"); pop != "" && d.Colo == "" {
		d.Colo = strings.ToUpper(leadingLetters(pop))
	}
	if id := h.get("x-amz-cf-id"); id != "" {
		d.RequestID = id
	}
	if sb := h.get("x-served-by"); sb != "" && d.Colo == "" && strings.HasPrefix(sb, "cache-") {
		parts := strings.Split(strings.Split(sb, ",")[0], "-")
		d.Colo = strings.ToUpper(parts[len(parts)-1])
	}
	if v := h.get("x-vercel-id"); v != "" {
		if d.RequestID == "" {
			d.RequestID = v
		}
		if d.Colo == "" {
			d.Colo = strings.ToUpper(leadingLetters(v))
		}
	}
	for _, n := range []string{"x-fastly-request-id", "x-nf-request-id", "x-azure-ref", "x-iinfo", "x-sucuri-id", "akamai-grn", "x-amz-request-id", "x-amzn-requestid", "x-request-id"} {
		if d.RequestID == "" {
			d.RequestID = h.get(n)
		}
	}
	if d.Colo != "" {
		d.ColoName = ColoName(d.Colo)
	}

	// Cache status.
	for _, n := range []string{"cf-cache-status", "x-cache", "akamai-cache-status", "x-vercel-cache", "cdn-cache", "x-cache-status", "x-proxy-cache"} {
		if v := h.get(n); v != "" {
			d.CacheStatus = v
			break
		}
	}

	d.KeyHeaders = keyHeaders(h)
	d.ServerTiming = ParseServerTiming(h.all("server-timing"))
	d.CFTiming = CloudflareTiming(d.ServerTiming, d.CDN == "Cloudflare")
	d.Block = detectBlock(status, h, body, d.CDN)
	d.Flags = flags(status, h, d)
	return d
}

func leadingLetters(s string) string {
	for i, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return s[:i]
		}
	}
	return s
}

var keyHeaderDefs = []struct {
	name, cat, note string
}{
	{"server", "edge", "Software that generated the response"},
	{"cf-ray", "edge", "Cloudflare Ray ID: <id>-<colo>"},
	{"cf-cache-status", "cache", "Cloudflare cache result (HIT/MISS/DYNAMIC/BYPASS/EXPIRED/REVALIDATED)"},
	{"cf-mitigated", "security", "Cloudflare mitigation applied (e.g. challenge)"},
	{"cf-apo-via", "cache", "Cloudflare APO cache state"},
	{"cf-edge-cache", "cache", "Cloudflare APO/edge cache directive"},
	{"cf-worker", "edge", "Response passed through a Cloudflare Worker"},
	{"cf-polished", "perf", "Cloudflare Polish image optimisation"},
	{"cf-bgj", "perf", "Cloudflare image optimisation"},
	{"cf-chl-gen", "security", "Cloudflare challenge generation"},
	{"cf-team", "edge", "Cloudflare Zero Trust team"},
	{"cf-access-domain", "security", "Cloudflare Access"},
	{"cf-connecting-ip", "edge", "Client IP as seen by Cloudflare (echoed)"},
	{"x-amz-cf-pop", "edge", "CloudFront edge POP"},
	{"x-amz-cf-id", "edge", "CloudFront request ID"},
	{"x-amzn-waf-action", "security", "AWS WAF action"},
	{"x-cache", "cache", "Cache result reported by the CDN"},
	{"x-served-by", "edge", "Fastly/Varnish cache node"},
	{"x-cache-hits", "cache", "Hit count at the cache node"},
	{"x-vercel-id", "edge", "Vercel request ID (region prefix)"},
	{"x-vercel-cache", "cache", "Vercel cache result"},
	{"x-vercel-mitigated", "security", "Vercel firewall mitigation"},
	{"x-nf-request-id", "edge", "Netlify request ID"},
	{"x-azure-ref", "edge", "Azure Front Door reference"},
	{"akamai-grn", "edge", "Akamai reference"},
	{"akamai-cache-status", "cache", "Akamai cache status"},
	{"x-iinfo", "edge", "Imperva request info"},
	{"age", "cache", "Seconds the object has been in a shared cache"},
	{"cache-control", "cache", "Caching directives"},
	{"cdn-cache-control", "cache", "CDN-specific caching directives"},
	{"cloudflare-cdn-cache-control", "cache", "Cloudflare-specific caching directives"},
	{"expires", "cache", ""},
	{"etag", "cache", ""},
	{"last-modified", "cache", ""},
	{"vary", "cache", "Cache key variance"},
	{"via", "edge", "Proxies the response passed through"},
	{"location", "origin", "Redirect target"},
	{"content-type", "origin", ""},
	{"content-encoding", "perf", "Compression applied"},
	{"alt-svc", "perf", "Alternative services (h3 = HTTP/3 advertised)"},
	{"server-timing", "perf", "Server timing metrics (Cloudflare: cfL4, cfEdge, cfOrigin)"},
	{"strict-transport-security", "security", "HSTS policy"},
	{"content-security-policy", "security", ""},
	{"x-frame-options", "security", ""},
	{"x-content-type-options", "security", ""},
	{"referrer-policy", "security", ""},
	{"permissions-policy", "security", ""},
	{"access-control-allow-origin", "security", "CORS"},
	{"set-cookie", "security", "Cookies set (look for __cf_bm, cf_clearance, __cflb)"},
	{"nel", "perf", "Network Error Logging"},
	{"report-to", "perf", ""},
	{"x-powered-by", "origin", "Origin framework"},
	{"x-request-id", "origin", ""},
	{"retry-after", "security", "Back-off hint (rate limiting)"},
	{"www-authenticate", "security", "Authentication challenge"},
}

func keyHeaders(h hdrs) []KeyHeader {
	var out []KeyHeader
	for _, def := range keyHeaderDefs {
		vals := h.all(def.name)
		if len(vals) == 0 {
			continue
		}
		v := strings.Join(vals, "\n")
		note := def.note
		if def.name == "set-cookie" {
			var names []string
			for _, c := range vals {
				names = append(names, strings.SplitN(c, "=", 2)[0])
			}
			v = strings.Join(names, ", ")
			note = fmt.Sprintf("%d cookie(s): %s", len(vals), note)
		}
		if def.name == "cf-ray" {
			if i := strings.LastIndexByte(v, '-'); i > 0 {
				if n := ColoName(v[i+1:]); n != "" {
					note = "Colo " + strings.ToUpper(v[i+1:]) + " — " + n
				}
			}
		}
		out = append(out, KeyHeader{Name: def.name, Value: v, Category: def.cat, Note: note})
	}
	return out
}

var (
	reCFErrorCode  = regexp.MustCompile(`(?i)error(?:\s+code)?[:\s]+(1\d{3}|5[23]\d)\b`)
	reCFErrorTitle = regexp.MustCompile(`(?i)<title>[^<]*?(?:error\s*)?(1\d{3}|52\d|530)\b[^<]*</title>`)
)

// CFErrorText describes a Cloudflare error code ("1020", "521"…), or "".
func CFErrorText(code string) string { return cfErrorCodes[code] }

var cfErrorCodes = map[string]string{
	"1000": "DNS points to prohibited IP",
	"1001": "DNS resolution error",
	"1002": "DNS points to prohibited IP / restricted",
	"1003": "Direct IP access not allowed",
	"1004": "Host not configured to serve web traffic",
	"1005": "Access denied: ASN banned by owner",
	"1006": "Access denied: IP banned by owner",
	"1007": "Access denied: IP banned by owner",
	"1008": "Access denied: IP banned by owner",
	"1009": "Access denied: country/region banned by owner",
	"1010": "Access denied: browser signature banned (Browser Integrity Check)",
	"1011": "Access denied: hotlinking denied",
	"1012": "Access denied",
	"1013": "HTTP hostname and TLS SNI mismatch",
	"1014": "CNAME cross-user banned",
	"1015": "Rate limited",
	"1016": "Origin DNS error",
	"1018": "Could not find host",
	"1019": "Compute server error",
	"1020": "Access denied: blocked by WAF/firewall rule",
	"1023": "Could not find host",
	"1025": "Please check back later (Workers plan limit)",
	"1033": "Argo Tunnel / Cloudflare Tunnel error",
	"1034": "Edge IP restricted",
	"1035": "Invalid request rewrite (URL rewrite)",
	"1036": "Invalid request rewrite (max length)",
	"1037": "Invalid rewrite rule (evaluation failed)",
	"1040": "Invalid request rewrite (header modification)",
	"1041": "Invalid request rewrite (header value)",
	"1101": "Worker threw a JavaScript exception",
	"1102": "Worker exceeded resource limits",
	"1104": "Script not found",
	"1200": "Cache connection limit",
	"520":  "Web server returned an unknown error",
	"521":  "Web server is down (origin refused connection)",
	"522":  "Connection timed out to origin",
	"523":  "Origin is unreachable",
	"524":  "A timeout occurred (origin did not respond in time)",
	"525":  "SSL handshake failed with origin",
	"526":  "Invalid SSL certificate at origin",
	"527":  "Railgun error",
	"530":  "Origin error (see 1xxx code in body)",
}

func detectBlock(status int, h hdrs, body, cdn string) *BlockInfo {
	lb := strings.ToLower(body)
	isCF := cdn == "Cloudflare"

	// --- Third-party bot protection, often deployed behind Cloudflare. Checked
	// first so it isn't mistaken for a Cloudflare-native action. ---
	if status >= 400 && h.get("cf-mitigated") == "" {
		behind := ""
		if isCF {
			behind = " running behind Cloudflare — not a Cloudflare WAF/Bot Management action (no cf-mitigated header)"
		}
		if h.has("x-datadome") || h.has("x-dd-b") || strings.Contains(lb, "captcha-delivery.com") || contains(h.get("server"), "datadome") {
			kind := "Bot block"
			if strings.Contains(lb, "captcha-delivery.com") {
				kind = "Bot challenge (captcha)"
			}
			return &BlockInfo{Blocked: true, Vendor: "DataDome", Kind: kind, Source: "edge", Detail: "DataDome bot protection" + behind}
		}
		if strings.Contains(lb, "px-captcha") || strings.Contains(lb, "_pxcaptcha") || strings.Contains(lb, "perimeterx") || h.has("x-px-block") {
			return &BlockInfo{Blocked: true, Vendor: "HUMAN/PerimeterX", Kind: "Bot challenge", Source: "edge", Detail: "HUMAN (PerimeterX) bot defender" + behind}
		}
	}

	// --- Cloudflare ---
	if isCF {
		if m := h.get("cf-mitigated"); m != "" {
			return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Challenge (" + m + ")", Source: "edge",
				Detail: "cf-mitigated: " + m + " — Managed/JS/Interactive challenge issued by a WAF, Bot Management or security rule"}
		}
		// Note: /cdn-cgi/challenge-platform/scripts/jsd/ is JavaScript Detections, injected into
		// ordinary pages — only the challenge orchestrator (/challenge-platform/h/) marks a challenge.
		if strings.Contains(lb, "<title>just a moment...</title>") || strings.Contains(lb, "_cf_chl_opt") ||
			strings.Contains(lb, "/cdn-cgi/challenge-platform/h/") && status >= 400 {
			return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Challenge page", Source: "edge",
				Detail: "Cloudflare challenge interstitial (Managed/JS challenge)"}
		}
		code := ""
		if m := reCFErrorTitle.FindStringSubmatch(body); m != nil {
			code = m[1]
		} else if m := reCFErrorCode.FindStringSubmatch(body); m != nil && len(body) < 20000 {
			code = m[1]
		}
		edgePage := strings.Contains(lb, "cf-error-details") || strings.Contains(lb, "cf-wrapper") ||
			strings.Contains(lb, "cloudflare ray id") || strings.HasPrefix(strings.TrimSpace(lb), "error code:")
		if strings.Contains(lb, "attention required! | cloudflare") || strings.Contains(lb, "sorry, you have been blocked") {
			b := &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Block page", Source: "edge",
				Detail: "Cloudflare 'Sorry, you have been blocked' — WAF managed/custom rule, IP Access rule or security level"}
			if code != "" {
				b.Code = code
				b.Detail = cfErrorCodes[code]
			}
			return b
		}
		if status >= 400 && isCFPlainTextBlock(h, body) {
			d := "Cloudflare plain-text block response (served to clients that don't accept HTML, no cf-mitigated) — " +
				"likely Block AI Bots / AI Crawl Control, or a WAF custom rule with the Block action. Check Security Events"
			if ray := h.get("cf-ray"); ray != "" {
				d += " for Ray ID " + ray
			} else {
				d += " for the Ray ID"
			}
			return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Blocked (WAF / AI bot rule)", Source: "edge", Detail: d}
		}
		if code != "" && (edgePage || status >= 500) {
			kind := "Edge error"
			if strings.HasPrefix(code, "10") {
				kind = "Access denied"
			}
			if code == "1015" {
				kind = "Rate limited"
			}
			if strings.HasPrefix(code, "52") || code == "530" {
				kind = "Origin error"
			}
			if strings.HasPrefix(code, "11") {
				kind = "Workers error"
			}
			return &BlockInfo{Blocked: status >= 400, Vendor: "Cloudflare", Kind: kind, Code: code, Source: "edge", Detail: cfErrorCodes[code]}
		}
		if status >= 520 && status <= 530 {
			c := strconv.Itoa(status)
			return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Origin error", Code: c, Source: "edge", Detail: cfErrorCodes[c]}
		}
		if status == 429 {
			return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Rate limited", Source: guessSource(edgePage),
				Detail: "429 through Cloudflare — rate limiting rule if edge page, otherwise origin"}
		}
		if status == 403 || status == 401 || status == 503 {
			if edgePage {
				return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Edge " + strconv.Itoa(status), Source: "edge",
					Detail: "Cloudflare-generated error page"}
			}
			return &BlockInfo{Blocked: true, Vendor: "Origin", Kind: strconv.Itoa(status) + " from origin", Source: "origin",
				Detail: "Response passed through Cloudflare but body is not a Cloudflare error page — likely generated by the origin"}
		}
		if loc := h.get("location"); strings.Contains(loc, "cloudflareaccess.com") || strings.Contains(loc, "/cdn-cgi/access/login") {
			return &BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Access login required", Source: "edge",
				Detail: "Redirect to Cloudflare Access login: " + loc}
		}
	}

	// --- Vercel ---
	if m := h.get("x-vercel-mitigated"); m != "" {
		return &BlockInfo{Blocked: true, Vendor: "Vercel", Kind: "Firewall " + m, Source: "edge", Detail: "x-vercel-mitigated: " + m}
	}
	// --- AWS ---
	if a := h.get("x-amzn-waf-action"); a != "" {
		return &BlockInfo{Blocked: true, Vendor: "AWS WAF", Kind: a, Source: "edge", Detail: "x-amzn-waf-action: " + a}
	}
	if cdn == "Amazon CloudFront" && status >= 400 && contains(h.get("x-cache"), "error from cloudfront") {
		k, d := "CloudFront "+strconv.Itoa(status), "Error generated by CloudFront"
		switch {
		case strings.Contains(lb, "request blocked"):
			k, d = "Request blocked", "CloudFront 'Request blocked' — AWS WAF rule or geo restriction"
		case strings.Contains(lb, "could not be satisfied"):
			d = "CloudFront 'The request could not be satisfied' — check origin, behaviour or WAF"
		}
		return &BlockInfo{Blocked: true, Vendor: "Amazon CloudFront", Kind: k, Source: "edge", Detail: d}
	}
	// --- Akamai ---
	if cdn == "Akamai" && status == 403 && strings.Contains(lb, "access denied") && strings.Contains(lb, "reference&#32;#") ||
		cdn == "Akamai" && status == 403 && strings.Contains(lb, "reference #") {
		return &BlockInfo{Blocked: true, Vendor: "Akamai", Kind: "Access Denied", Source: "edge", Detail: "Akamai edge denial (Kona/App & API Protector/Bot Manager)"}
	}
	// --- Imperva / Sucuri / bot vendors ---
	if strings.Contains(lb, "incapsula incident id") || strings.Contains(lb, "_incapsula_resource") {
		return &BlockInfo{Blocked: true, Vendor: "Imperva", Kind: "Incident page", Source: "edge", Detail: "Imperva/Incapsula block or challenge"}
	}
	if strings.Contains(lb, "sucuri website firewall") {
		return &BlockInfo{Blocked: true, Vendor: "Sucuri", Kind: "Access denied", Source: "edge", Detail: "Sucuri WAF block"}
	}
	// --- generic ---
	switch status {
	case 401:
		return &BlockInfo{Blocked: true, Vendor: vendorOr(cdn), Kind: "Authentication required", Source: "unknown", Detail: h.get("www-authenticate")}
	case 403:
		return &BlockInfo{Blocked: true, Vendor: vendorOr(cdn), Kind: "Forbidden", Source: "unknown"}
	case 407:
		return &BlockInfo{Blocked: true, Vendor: "Proxy", Kind: "Proxy authentication required", Source: "unknown"}
	case 429:
		return &BlockInfo{Blocked: true, Vendor: vendorOr(cdn), Kind: "Rate limited", Source: "unknown", Detail: "retry-after: " + h.get("retry-after")}
	case 451:
		return &BlockInfo{Blocked: true, Vendor: vendorOr(cdn), Kind: "Unavailable for legal reasons", Source: "unknown"}
	}
	return nil
}

// cfPlainTextBlockBodies are the exact bodies Cloudflare's edge sends for a block when
// the client doesn't accept HTML (e.g. AI crawlers hitting Block AI Bots / AI Crawl
// Control, or a WAF Block rule). Matched exactly so an origin's own short text/plain
// 403 isn't swallowed.
var cfPlainTextBlockBodies = []string{"Your request was blocked."}

// isCFPlainTextBlock reports whether the response is Cloudflare's plain-text block
// body: server: cloudflare, text/plain, and the whole (trimmed) body is a known string.
func isCFPlainTextBlock(h hdrs, body string) bool {
	if !strings.EqualFold(strings.TrimSpace(h.get("server")), "cloudflare") {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(h.get("content-type")))
	if ct != "text/plain" && !strings.HasPrefix(ct, "text/plain;") {
		return false
	}
	b := strings.TrimSpace(body)
	for _, s := range cfPlainTextBlockBodies {
		if b == s {
			return true
		}
	}
	return false
}

func guessSource(edgePage bool) string {
	if edgePage {
		return "edge"
	}
	return "origin"
}

func vendorOr(cdn string) string {
	if cdn == "" {
		return "Unknown"
	}
	return cdn
}

func flags(status int, h hdrs, d Detection) []Flag {
	var f []Flag
	add := func(level, format string, a ...any) {
		f = append(f, Flag{Level: level, Text: fmt.Sprintf(format, a...)})
	}

	if d.CDN != "" {
		loc := ""
		if d.Colo != "" {
			loc = " · " + d.Colo
			if d.ColoName != "" {
				loc += " (" + d.ColoName + ")"
			}
		}
		add("info", "%s%s", d.CDN, loc)
	}
	if cs := strings.ToUpper(d.CacheStatus); cs != "" {
		switch {
		case strings.Contains(cs, "HIT"):
			add("ok", "Cache %s", d.CacheStatus)
		case strings.Contains(cs, "MISS") || strings.Contains(cs, "EXPIRED"):
			add("warn", "Cache %s", d.CacheStatus)
		default:
			add("info", "Cache %s", d.CacheStatus)
		}
	}
	if as := h.get("alt-svc"); strings.Contains(as, "h3") {
		add("ok", "HTTP/3 advertised")
	}
	if hsts := h.get("strict-transport-security"); hsts != "" {
		add("ok", "HSTS %s", hsts)
	}
	if h.has("cf-worker") {
		add("info", "Worker: %s", h.get("cf-worker"))
	}
	for _, c := range h.all("set-cookie") {
		name := strings.SplitN(c, "=", 2)[0]
		switch name {
		case "__cf_bm":
			add("info", "Bot Management cookie (__cf_bm)")
		case "cf_clearance":
			add("info", "Challenge clearance cookie")
		case "__cflb":
			add("info", "Load Balancer session affinity (__cflb)")
		case "__cfruid":
			add("info", "Rate limiting cookie (__cfruid)")
		}
	}
	f = append(f, timingFlags(d.CFTiming)...)
	if age := h.get("age"); age != "" {
		add("info", "Age %ss", age)
	}
	if d.Block != nil && d.Block.Blocked {
		f = append([]Flag{{Level: "bad", Text: d.Block.Vendor + ": " + d.Block.Kind}}, f...)
	}
	return f
}
