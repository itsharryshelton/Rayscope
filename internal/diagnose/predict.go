package diagnose

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/probe"
)

// SSL/TLS encryption modes, as the zone setting `ssl` names them. Semantics
// from https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/
// (checked 2026-11-05):
//   - off: no HTTPS for visitors (HTTPS requests are redirected to HTTP);
//     Cloudflare → origin is plain HTTP.
//   - flexible: visitors may use HTTPS; Cloudflare → origin is always plain
//     HTTP. An origin that redirects HTTP to HTTPS loops.
//   - full: HTTPS visitors → TLS to the origin on 443, certificate not
//     validated (expired, self-signed, wrong name all fine); a failed
//     handshake is a 525. HTTP visitors → plain HTTP to the origin.
//   - strict ("Full (strict)"): as Full, plus the certificate must be
//     unexpired, issued by a publicly trusted CA or the Cloudflare Origin CA,
//     and cover the hostname — otherwise 526.
//   - origin_pull ("Strict (SSL-Only Origin Pull)", Enterprise only): always
//     TLS to the origin, validated as Full (strict), whatever the visitor used.
var modeOrder = []string{"off", "flexible", "full", "strict", "origin_pull"}

var modeLabels = map[string]string{
	"off":         "Off",
	"flexible":    "Flexible",
	"full":        "Full",
	"strict":      "Full (strict)",
	"origin_pull": "Strict (SSL-only origin pull)",
}

var (
	httpModes   = []string{"off", "flexible"}               // Cloudflare → origin over plain HTTP
	tlsModes    = []string{"full", "strict", "origin_pull"} // Cloudflare → origin over TLS (HTTPS visitors)
	strictModes = []string{"strict", "origin_pull"}         // certificate validated
	allModes    = []string{"off", "flexible", "full", "strict", "origin_pull"}
)

// Modes lists the SSL/TLS mode API values, weakest first.
func Modes() []string { return append([]string{}, modeOrder...) }

// ModeLabel is the dashboard name of an SSL/TLS mode ("" for unknown).
func ModeLabel(m string) string { return modeLabels[m] }

// CanonicalMode maps an SSL/TLS mode name (API value or dashboard wording)
// to its API value. "" is valid and means unknown.
func CanonicalMode(s string) (string, bool) {
	k := strings.ToLower(strings.TrimSpace(s))
	k = strings.NewReplacer("(", "", ")", "", "-", "_", " ", "_").Replace(k)
	switch k {
	case "", "auto", "unknown":
		return "", true
	case "off":
		return "off", true
	case "flexible", "flex":
		return "flexible", true
	case "full":
		return "full", true
	case "strict", "full_strict", "fullstrict":
		return "strict", true
	case "origin_pull", "originpull", "strict_origin_pull", "strict_ssl_only_origin_pull", "ssl_only_origin_pull", "ssl_only":
		return "origin_pull", true
	}
	return "", false
}

func labels(ms []string) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, ModeLabel(m))
	}
	return out
}

func joinLabels(ms []string) string { return orList(labels(ms)) }

func orList(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " or " + xs[len(xs)-1]
}

func has(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// cause is the usual explanation and fix for an error code.
type cause struct{ cause, fix string }

// causes, from Cloudflare's 5xx troubleshooting pages
// (developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/).
var causes = map[string]cause{
	"520": {"The origin returned an empty, unknown or unexpected response — it closed or reset the connection after the request, sent malformed headers, or crashed mid-response.",
		"Check the origin's error logs at the time of the Ray ID: crashes, connection resets from a firewall or security module, very large headers or cookies."},
	"521": {"The origin refused Cloudflare's TCP connection: the web server is down, or a firewall or security plugin rejects Cloudflare's IPs.",
		"Make sure the web server is running and listening on :443 (Full / Full (strict)) or :80 (Off / Flexible), and allow Cloudflare's IP ranges (https://www.cloudflare.com/ips/) through the origin firewall."},
	"522": {"Cloudflare's TCP connection to the origin timed out (no answer within 19 s), or the origin didn't acknowledge the request within 90 s — usually a firewall dropping Cloudflare's IPs, a wrong origin IP in DNS, or an overloaded origin.",
		"Allow Cloudflare's IP ranges in the origin firewall / cloud security group, check the DNS record points at the current origin IP, and check origin load and connection limits."},
	"523": {"Cloudflare couldn't route to the origin — the origin IP in DNS is wrong or private, or its network is down.",
		"Check the A/AAAA record's content is the origin's current public IP; ask the hosting provider about routing problems."},
	"524": {"Cloudflare connected, but the origin didn't send an HTTP response within 125 s (the Proxy Read Timeout).",
		"Make the slow request faster, or run long jobs in the background and poll for the result. Enterprise zones can raise the Proxy Read Timeout (up to 6,000 s); otherwise serve long-running endpoints from a DNS-only hostname."},
	"525": {"The TLS handshake between Cloudflare and the origin failed (SSL/TLS mode Full or Full (strict)): no certificate on :443, the origin doesn't answer TLS for this SNI, or no cipher suite in common.",
		"Install a certificate for this hostname on :443 (a free Cloudflare Origin CA certificate works), make sure the server answers TLS for this SNI, and enable TLS 1.2+ with modern ECDHE-AES-GCM ciphers."},
	"526": {"Under Full (strict), the origin's certificate failed validation: expired, self-signed or from an untrusted CA, not covering the hostname, or missing its intermediates.",
		"Install a publicly trusted or Cloudflare Origin CA certificate that covers the hostname, with its full chain. As a stopgap, switch the zone to Full (no validation)."},
	"530": {"Cloudflare returned 530 with a 1xxx error on the page — usually 1016 (origin DNS error) or 1033 (Cloudflare Tunnel not connected).",
		"Read the 1xxx code on the error page: for 1016 make sure the origin hostname / CNAME target resolves; for 1033 make sure cloudflared is running and the tunnel is healthy."},
	"530/1016": {"Error 1016: Cloudflare couldn't resolve the origin — the CNAME target (or load balancer origin) for this hostname doesn't resolve in public DNS.",
		"Fix the DNS record so its target resolves (or point it at the origin IP)."},
	"530/1033": {"Error 1033: the hostname routes to a Cloudflare Tunnel that has no healthy connection — cloudflared isn't running or can't reach Cloudflare.",
		"Start cloudflared on the origin (check `cloudflared tunnel info`), and make sure the tunnel's public hostname points at a reachable local service."},
	"loop": {"Under Flexible (and Off) Cloudflare talks plain HTTP to the origin. An origin that redirects HTTP to HTTPS sends every request back to HTTPS, so visitors loop (ERR_TOO_MANY_REDIRECTS).",
		"Switch the zone to Full or Full (strict) — the origin already serves HTTPS — or stop redirecting at the origin and use Always Use HTTPS on Cloudflare instead."},
}

func codeText(code string) string {
	switch code {
	case "loop":
		return "redirect loop"
	case "mtls":
		return "client certificate required"
	case "":
		return "an error"
	}
	if t := probe.CFErrorText(code); t != "" {
		return code + " " + t
	}
	return code
}

// finding is one origin-side observation and the SSL/TLS modes it breaks.
type finding struct {
	ip       string
	works    string // no | unknown | risk | "" (informational)
	code     string
	title    string
	detail   string
	fix      string
	evidence []string
	modes    []string
}

func rank(works string) int {
	switch works {
	case "no":
		return 3
	case "unknown":
		return 2
	case "risk":
		return 1
	}
	return 0
}

type analysis struct {
	r *Result
}

// analyse turns the probes in r into findings, mode predictions and verdicts.
func analyse(r *Result) {
	a := &analysis{r: r}
	var all []finding
	tested := 0
	for i := range r.Origins {
		o := &r.Origins[i]
		if o.Cloudflare {
			continue
		}
		tested++
		fs := a.originFindings(o)
		o.Modes = originModes(o, fs, r.Host)
		all = append(all, fs...)
	}
	r.Modes = a.aggregateModes()
	r.Verdicts = a.verdicts(all, tested)
}

func (a *analysis) originFindings(o *Origin) []finding {
	var fs []finding
	add := func(f finding) {
		f.ip = o.IP
		fs = append(fs, f)
	}
	ip := o.IP
	if o.Private {
		add(finding{works: "no", code: "523", modes: allModes,
			title:  ip + " is a private or reserved address",
			detail: "Cloudflare connects to origins over the Internet, so it can't reach a private, CGNAT or documentation address — visitors get 523 (or 522).",
			fix:    "Point the DNS record at the origin's public IP, or reach a private origin through a Cloudflare Tunnel."})
	}
	p443, p80 := o.port(0), o.port(1)

	// Off / Flexible: plain HTTP to the HTTP port.
	httpBroken := false
	if f, ok := a.portFinding(o, p80, httpModes); ok {
		add(f)
		httpBroken = f.works == "no"
	} else if h := o.HTTP; h != nil {
		switch {
		case !h.Answered() && !h.TimedOut:
			httpBroken = true
			add(finding{works: "no", code: "520", modes: httpModes,
				title:    fmt.Sprintf("%s:%d accepts connections but sends no valid HTTP response", ip, h.Port),
				detail:   "Plain HTTP to the origin failed (" + exposure.DescribeErr(h.Error) + "). Under Off / Flexible Cloudflare would return 520 (unknown error).",
				evidence: []string{"GET " + h.URL + " pinned to " + ip + ": " + h.Error},
				fix:      causes["520"].fix})
		case h.RedirectsToHTTPS:
			httpBroken = true
			add(finding{works: "no", code: "loop", modes: httpModes,
				title:    fmt.Sprintf("Plain HTTP on %s redirects to HTTPS — a redirect loop under Flexible", ip),
				detail:   causes["loop"].cause,
				evidence: []string{fmt.Sprintf("GET %s pinned to %s → %d, Location: %s (sent X-Forwarded-Proto: https and CF-Visitor, as Cloudflare does)", h.URL, ip, h.Status, h.Location)},
				fix:      causes["loop"].fix})
		}
	}

	// Full / Full (strict) / Strict: TLS to the HTTPS port.
	if f, ok := a.portFinding(o, p443, tlsModes); ok {
		add(f)
	} else if t := o.TLS; t != nil {
		hs := o.HTTPS
		switch {
		case t.ClientCertRequired:
			add(a.mtlsFinding(o))
		case !t.OK:
			add(finding{works: "no", code: "525", modes: tlsModes,
				title:    fmt.Sprintf("TLS handshake with %s fails (SNI %s)", ip, t.SNI),
				detail:   "The origin accepts TCP on :" + strconv.Itoa(t.Port) + " but the TLS handshake fails, so Full and Full (strict) give 525. Causes: no certificate for this hostname, the server doesn't answer TLS for this SNI, or no cipher suite in common (this check uses Go's TLS client, whose offer is close to — not identical to — Cloudflare's).",
				evidence: []string{"handshake error: " + t.Error},
				fix:      causes["525"].fix})
		case hs != nil && !hs.Answered() && !hs.TimedOut:
			add(finding{works: "no", code: "520", modes: tlsModes,
				title:    fmt.Sprintf("%s completes TLS but sends no valid HTTP response", ip),
				detail:   "The HTTPS request failed after the handshake (" + exposure.DescribeErr(hs.Error) + "). Under Full / Full (strict) Cloudflare would return 520 (unknown error).",
				evidence: []string{"GET " + hs.URL + " pinned to " + ip + ": " + hs.Error},
				fix:      causes["520"].fix})
		}
		if c := t.Cert; c != nil {
			certEv := certEvidence(c)
			switch {
			case !c.ValidForStrict:
				ev := certEv
				if c.MissingIntermediates {
					ev = append(ev, "The origin sent only its leaf certificate — no intermediates.")
				}
				add(finding{works: "no", code: "526", modes: strictModes,
					title:    fmt.Sprintf("%s's certificate fails Full (strict) validation", ip),
					detail:   "Under Full (strict) Cloudflare would return 526. The certificate: " + strings.Join(c.Problems, "; ") + ". Full doesn't validate it. (A self-signed certificate is accepted if it's in the zone's Custom Origin Trust Store, which the pull doesn't read.)",
					evidence: ev, fix: causes["526"].fix})
			default:
				if c.DaysLeft < ExpiryWarnDays {
					add(finding{works: "risk", code: "526", modes: strictModes,
						title:    fmt.Sprintf("%s's certificate expires in %s — then 526 under Full (strict)", ip, daysText(c.DaysLeft)),
						detail:   fmt.Sprintf("The certificate is valid today but expires on %s. Full (strict) refuses expired certificates, so visitors will get 526 from then on (Full keeps working). Cloudflare doesn't send expiry notices for Origin CA certificates.", c.NotAfter.UTC().Format("2006-01-02 15:04 MST")),
						evidence: certEv, fix: "Renew the origin certificate (and its automation) before it expires."})
				}
				if c.MissingIntermediates {
					add(finding{works: "risk", code: "526", modes: strictModes,
						title:    fmt.Sprintf("%s sends no intermediate certificates", ip),
						detail:   "The origin sent only its leaf. This machine completed the chain (Windows fetches missing intermediates), but Cloudflare may not — an incomplete chain is a listed cause of 526 under Full (strict).",
						evidence: certEv, fix: "Serve the full chain (leaf + intermediates), e.g. fullchain.pem rather than cert.pem."})
				}
			}
		}
	}

	// Plain-HTTP visitors still reach the HTTP port under Full / Full (strict)
	// unless Always Use HTTPS redirects them first.
	if z := a.r.Zone; z != nil && z.AlwaysUseHTTPS == "off" && httpBroken {
		add(finding{works: "risk", code: "", modes: []string{"full", "strict"},
			title:  fmt.Sprintf("Plain-HTTP visitors to %s would hit the broken HTTP path", ip),
			detail: "Under Full and Full (strict) Cloudflare proxies http:// visitors to the origin over plain HTTP, and Always Use HTTPS is off, so those visitors see the HTTP-path error.",
			fix:    "Turn on Always Use HTTPS (SSL/TLS → Edge Certificates), or fix the origin's HTTP listener."})
	}

	for _, c := range []struct {
		h     *HTTPCheck
		modes []string
	}{{o.HTTPS, tlsModes}, {o.HTTP, httpModes}} {
		if f, ok := slowFinding(c.h, c.modes); ok {
			add(f)
		}
	}
	return fs
}

// portFinding explains a TCP connect that didn't open; ok=false when it did.
func (a *analysis) portFinding(o *Origin, p PortCheck, modes []string) (finding, bool) {
	if p.Open() {
		return finding{}, false
	}
	ip, port := o.IP, p.Port
	ev := []string{fmt.Sprintf("TCP connect %s → %s after %.0f ms", joinHostPort(ip, port), p.State, p.Ms)}
	if p.Error != "" {
		ev = append(ev, p.Error)
	}
	f := finding{modes: modes, evidence: ev}
	switch p.State {
	case "refused":
		f.works, f.code = "no", "521"
		f.title = fmt.Sprintf("%s refuses connections on :%d", ip, port)
		f.detail = fmt.Sprintf("The TCP connection to :%d was actively refused — nothing listens there, or a firewall rejects this source. Cloudflare connects to :%d under %s, which gives 521 (web server is down).", port, port, joinLabels(modes))
		f.fix = causes["521"].fix
		if a.r.Edge.healthy() {
			f.works = "unknown"
			f.detail += " The edge answers normally right now, so this IP may refuse only sources other than Cloudflare — or it isn't the origin Cloudflare uses."
		}
	case "timeout":
		f.works, f.code = "unknown", "522"
		f.title = fmt.Sprintf("%s doesn't answer on :%d from here", ip, port)
		f.detail = fmt.Sprintf("No reply to the TCP connect within %.0f s. If Cloudflare sees the same it returns 522 (it waits %.0f s for the connection) under %s. Expected if the origin firewall only admits Cloudflare's IP ranges — not proof of a 522.",
			p.Ms/1000, TCPConnectTimeout.Seconds(), joinLabels(modes))
		f.fix = causes["522"].fix
	case "unreachable":
		f.works, f.code = "unknown", "523"
		f.title = fmt.Sprintf("No route to %s from here", ip)
		f.detail = fmt.Sprintf("The network reported %s as unreachable on :%d. If Cloudflare can't route to it either, visitors get 523 under %s.", ip, port, joinLabels(modes))
		f.fix = causes["523"].fix
	default:
		f.works = "unknown"
		f.title = fmt.Sprintf("TCP connect to %s:%d failed (%s)", ip, port, p.State)
		f.detail = "The connection failed before any HTTP exchange: " + exposure.DescribeErr(p.Error) + "."
	}
	return f, true
}

func (a *analysis) mtlsFinding(o *Origin) finding {
	errText := o.TLS.Error
	if errText == "" && o.HTTPS != nil {
		errText = firstNonEmpty(o.HTTPS.Error, fmt.Sprintf("HTTP %d: \"No required SSL certificate was sent\"", o.HTTPS.Status))
	}
	f := finding{code: "mtls", modes: tlsModes, works: "unknown",
		title:    o.IP + " requires a TLS client certificate (mTLS)",
		evidence: []string{"origin response without a client certificate: " + errText}}
	z := a.r.Zone
	switch {
	case z != nil && z.AOP != nil && *z.AOP:
		f.detail = "The origin demands a client certificate — consistent with Authenticated Origin Pulls, which is on for the zone, so Cloudflare presents its certificate. The rest of the HTTPS path can't be verified from here (this machine doesn't hold Cloudflare's client certificate)."
	case z != nil && z.AOP != nil:
		f.works, f.code = "no", "525"
		f.detail = "The origin demands a client certificate, but zone-level Authenticated Origin Pulls is off, so Cloudflare won't present one and the handshake fails (525) — unless per-hostname AOP covers this hostname (the pull reads only the zone-level setting)."
		f.fix = "Enable Authenticated Origin Pulls for the zone or hostname, or stop requiring a client certificate at the origin."
	default:
		f.detail = "The origin demands a client certificate — consistent with Authenticated Origin Pulls. If AOP isn't enabled for this zone or hostname, Cloudflare's handshake fails (525). Pull the customer's settings to see the zone's AOP state."
	}
	return f
}

// slowFinding judges how long the origin took to answer against Cloudflare's
// 125 s Proxy Read Timeout (524).
func slowFinding(h *HTTPCheck, modes []string) (finding, bool) {
	if h == nil {
		return finding{}, false
	}
	limit := float64(ProxyReadTimeout.Milliseconds())
	f := finding{code: "524", modes: modes, fix: causes["524"].fix}
	scheme := "HTTPS"
	if strings.HasPrefix(h.URL, "http:") {
		scheme = "plain HTTP"
	}
	ev := "GET " + h.URL
	switch {
	case h.TimedOut && float64(h.CapMs) >= limit:
		f.works = "no"
		f.title = fmt.Sprintf("No %s response within %.0f s — 524", scheme, limit/1000)
		f.detail = "The origin accepted the request but sent no response within Cloudflare's 125 s Proxy Read Timeout, so visitors get 524."
		ev += ": " + h.Error
	case h.TimedOut:
		f.works = "risk"
		f.title = fmt.Sprintf("No %s response within the %.0f s cap", scheme, float64(h.CapMs)/1000)
		f.detail = fmt.Sprintf("The origin accepted the request but sent nothing within %.0f s. Cloudflare waits 125 s, then returns 524 — rerun with a 125 s cap to see whether it answers in time.", float64(h.CapMs)/1000)
		ev += ": " + h.Error
	case h.Answered() && h.TTFBMs >= 100000:
		f.works = "risk"
		f.title = fmt.Sprintf("%s takes %.0f s to respond — close to the 125 s limit (524)", scheme, h.TTFBMs/1000)
		f.detail = "Any slower and Cloudflare returns 524."
	case h.Answered() && h.TTFBMs >= 60000:
		f.works = "risk"
		f.title = fmt.Sprintf("Slow origin: %.0f s to first byte over %s", h.TTFBMs/1000, scheme)
		f.detail = "Within Cloudflare's 125 s limit, but a busier origin could cross it (524)."
	case h.Answered() && h.TTFBMs >= 10000:
		f.title = fmt.Sprintf("Origin took %.1f s to first byte over %s", h.TTFBMs/1000, scheme)
		f.detail = "Well within Cloudflare's 125 s limit."
	default:
		return f, false
	}
	if h.Answered() {
		ev += fmt.Sprintf(" → %d, first byte after %.1f s", h.Status, h.TTFBMs/1000)
	}
	f.detail += " Timed from here for this path; Cloudflare's own wait may differ, and other paths may be slower."
	f.evidence = []string{ev}
	return f, true
}

func certEvidence(c *CertCheck) []string {
	ev := []string{
		fmt.Sprintf("Subject %s · issuer %s", c.Subject, c.Issuer),
		fmt.Sprintf("Valid %s → %s (%s)", c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02"), daysLeftText(c.DaysLeft)),
		"SANs: " + sanList(c.SANs, c.SANCount),
	}
	switch {
	case c.OriginCA:
		ev = append(ev, "Chains to the Cloudflare Origin CA root (trusted by Cloudflare, not by browsers)")
	case c.PublicTrusted:
		ev = append(ev, "Chains to a publicly trusted root")
	case c.TrustError != "":
		ev = append(ev, "Not publicly trusted: "+c.TrustError)
	}
	return ev
}

func daysText(d int) string {
	switch {
	case d <= 0:
		return "less than a day"
	case d == 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", d)
}

func daysLeftText(d int) string {
	if d < 0 {
		return fmt.Sprintf("expired %d days ago", -d)
	}
	return daysText(d) + " left"
}

// originModes predicts each mode for one origin from its findings.
func originModes(o *Origin, fs []finding, host string) []ModePrediction {
	out := make([]ModePrediction, 0, len(modeOrder))
	for _, m := range modeOrder {
		mp := ModePrediction{Mode: m, Label: ModeLabel(m)}
		var worst *finding
		for i := range fs {
			f := &fs[i]
			if f.works == "" || !has(f.modes, m) {
				continue
			}
			if worst == nil || rank(f.works) > rank(worst.works) {
				worst = f
			}
		}
		if worst != nil {
			mp.Works, mp.Code, mp.Reason = worst.works, worst.code, worst.title
		} else {
			mp.Works, mp.Reason = pathWorks(o, m, host)
		}
		out = append(out, mp)
	}
	return out
}

// pathWorks describes a mode's origin path that produced no finding.
func pathWorks(o *Origin, m, host string) (string, string) {
	if has(httpModes, m) {
		if !o.HTTP.Answered() {
			return "unknown", "plain HTTP not tested"
		}
		r := fmt.Sprintf(":%d answers %d over plain HTTP", o.HTTP.Port, o.HTTP.Status)
		if m == "off" {
			r += " (but visitors get no HTTPS at all)"
		} else {
			r += " (Cloudflare → origin unencrypted)"
		}
		return "yes", r
	}
	t := o.TLS
	if t == nil || !t.OK || !o.HTTPS.Answered() {
		return "unknown", "HTTPS not tested"
	}
	r := fmt.Sprintf("TLS handshake OK (%s), HTTPS answers %d", t.Version, o.HTTPS.Status)
	if has(strictModes, m) {
		c := t.Cert
		if c == nil {
			return "unknown", r + "; certificate not checked"
		}
		issuer := "publicly trusted"
		if c.OriginCA {
			issuer = "Cloudflare Origin CA"
		}
		r += fmt.Sprintf("; certificate valid for %s (%s, %s)", host, issuer, daysLeftText(c.DaysLeft))
	} else if t.Cert != nil && !t.Cert.ValidForStrict {
		r += " (the certificate isn't validated under Full)"
	}
	if m == "origin_pull" {
		r += " — Enterprise zones only"
	}
	return "yes", r
}

func (a *analysis) probed() []*Origin {
	var out []*Origin
	for i := range a.r.Origins {
		if !a.r.Origins[i].Cloudflare && len(a.r.Origins[i].Modes) == len(modeOrder) {
			out = append(out, &a.r.Origins[i])
		}
	}
	return out
}

// aggregateModes combines per-origin predictions: Cloudflare may use any of
// the origin IPs, so a mode is only as good as its worst origin.
func (a *analysis) aggregateModes() []ModePrediction {
	probed := a.probed()
	out := make([]ModePrediction, 0, len(modeOrder))
	for idx, m := range modeOrder {
		mp := ModePrediction{Mode: m, Label: ModeLabel(m), Current: m == a.r.SSLMode}
		if len(probed) == 0 {
			mp.Works, mp.Reason = "unknown", "no origin IP tested"
			out = append(out, mp)
			continue
		}
		mp.Works = "yes"
		for _, o := range probed {
			if p := o.Modes[idx]; rank(p.Works) > rank(mp.Works) {
				mp.Works, mp.Code = p.Works, p.Code
			}
		}
		var reasons []string
		for _, o := range probed {
			p := o.Modes[idx]
			if mp.Works != "yes" && p.Works == "yes" {
				continue
			}
			if len(probed) > 1 {
				reasons = append(reasons, o.IP+": "+p.Reason)
			} else {
				reasons = append(reasons, p.Reason)
			}
		}
		mp.Reason = strings.Join(reasons, "; ")
		out = append(out, mp)
	}
	return out
}

func (a *analysis) verdicts(fs []finding, tested int) []Verdict {
	r := a.r
	var head, body []Verdict
	if v, ok := edgeVerdict(r.Edge, r.Host); ok {
		head = append(head, v)
	}
	if tested == 0 {
		head = append(head, a.noOriginVerdict())
	} else {
		head = append(head, a.modeSummary())
	}
	for _, f := range fs {
		body = append(body, a.toVerdict(f))
	}
	if z := r.Zone; z != nil && z.AOP != nil && *z.AOP && tested > 0 && !anyCode(fs, "mtls") {
		body = append(body, Verdict{Level: "info", Code: "aop", Title: "Authenticated Origin Pulls is on for the zone",
			Detail: "Cloudflare presents its client certificate to the origin. Whether the origin accepts it can't be checked from here — this machine doesn't hold Cloudflare's certificate. If the origin trusts a different CA than the one AOP uses, the handshake fails (525)."})
	}
	for _, o := range r.Origins {
		if o.Cloudflare {
			body = append(body, Verdict{Level: "info", Code: "cloudflare-ip", IP: o.IP, Title: o.IP + " is a Cloudflare edge IP — skipped",
				Detail: "That address belongs to Cloudflare, so it's the edge (or another proxied hostname), not an origin."})
		}
	}
	sort.SliceStable(body, func(i, j int) bool { return levelRank(body[i].Level) > levelRank(body[j].Level) })
	return append(head, body...)
}

func anyCode(fs []finding, code string) bool {
	for _, f := range fs {
		if f.code == code {
			return true
		}
	}
	return false
}

func levelRank(l string) int {
	switch l {
	case "bad":
		return 3
	case "warn":
		return 2
	case "ok":
		return 1
	}
	return 0
}

func (a *analysis) toVerdict(f finding) Verdict {
	r, e := a.r, a.r.Edge
	v := Verdict{Code: f.code, Title: f.title, Detail: f.detail, Evidence: append([]string{}, f.evidence...), Fix: f.fix, IP: f.ip, Modes: labels(f.modes)}
	edgeSame := e.Code() != "" && e.Code() == f.code
	affects := r.SSLMode != "" && has(f.modes, r.SSLMode)
	switch {
	case f.works == "":
		v.Level = "info"
	case r.SSLMode == "":
		v.Level = "warn"
		if edgeSame {
			v.Level = "bad"
		}
	case !affects:
		v.Level = "info"
	case f.works == "no":
		v.Level = "bad"
		if e.healthy() {
			v.Level = "warn"
			v.Evidence = append(v.Evidence, fmt.Sprintf("But the edge answers %d for this path right now, which doesn't fit — check for a Configuration or Origin Rule overriding the SSL/TLS mode or origin, a cached response, or whether this IP is the origin Cloudflare actually uses.", e.Status))
		}
	default:
		v.Level = "warn"
		if edgeSame && f.works == "unknown" {
			v.Level = "bad"
		}
	}
	if edgeSame {
		v.Evidence = append(v.Evidence, fmt.Sprintf("The edge returns the same error: %d%s.", e.Status, rayText(e)))
	}
	return v
}

func rayText(e *Edge) string {
	if e == nil || e.RayID == "" {
		return ""
	}
	s := " (Ray ID " + e.RayID
	if e.Colo != "" {
		s += ", " + e.Colo
	}
	return s + ")"
}

func edgeVerdict(e *Edge, host string) (Verdict, bool) {
	if e == nil {
		return Verdict{}, false
	}
	var ev []string
	if e.Status > 0 {
		ev = append(ev, fmt.Sprintf("GET %s → %d%s", e.URL, e.Status, rayText(e)))
	}
	switch {
	case e.Error != "":
		return Verdict{Level: "bad", Code: "edge", Title: "No response from the edge for " + host,
			Detail:   exposure.DescribeErr(e.Error) + " — check that the hostname resolves and is proxied through Cloudflare.",
			Evidence: []string{"GET " + e.URL + ": " + e.Error}}, true
	case !e.Cloudflare:
		return Verdict{Level: "warn", Code: "edge", Title: fmt.Sprintf("%s isn't served through Cloudflare (%s)", host, firstNonEmpty(e.CDN, "no CDN detected")),
			Detail:   fmt.Sprintf("The edge answered %d without Cloudflare's headers. The 52x codes and SSL/TLS modes here are Cloudflare's: the direct origin checks still hold, but they can't predict what this edge does.", e.Status),
			Evidence: ev}, true
	case e.OriginError():
		code := e.Code()
		c := causes[code]
		title := fmt.Sprintf("Edge returns %d — %s", e.Status, probe.CFErrorText(code))
		if e.Status == 530 && e.ErrorCode != "" && e.ErrorCode != "530" {
			title = fmt.Sprintf("Edge returns 530 — error %s: %s", e.ErrorCode, firstNonEmpty(probe.CFErrorText(e.ErrorCode), e.ErrorText))
			if c2, ok := causes["530/"+e.ErrorCode]; ok {
				c = c2
			}
		}
		return Verdict{Level: "bad", Code: code, Title: title, Detail: c.cause, Fix: c.fix, Evidence: ev}, true
	case e.BlockKind != "" && e.Status >= 400:
		d := strings.TrimSuffix(firstNonEmpty(e.ErrorText, "A security rule acted before the origin was involved"), ".") + "."
		if strings.Contains(strings.ToLower(e.BlockKind), "origin") {
			d += " Cloudflare reached the origin, so this isn't a connectivity problem."
		} else {
			d += " Not an origin connectivity problem — the 403 / WAF matrix or a Ray ID lookup shows which rule."
		}
		return Verdict{Level: "info", Code: "edge", Title: fmt.Sprintf("Edge answers %d — %s", e.Status, e.BlockKind), Detail: d, Evidence: ev}, true
	case e.Status >= 500:
		return Verdict{Level: "warn", Code: "edge", Title: fmt.Sprintf("Edge passes through a %d from the origin", e.Status),
			Detail:   fmt.Sprintf("Not a Cloudflare 52x: the origin (or an application behind Cloudflare) produced this %d and Cloudflare passed it on — check the origin's application logs.", e.Status),
			Evidence: ev}, true
	}
	where := ""
	if e.Colo != "" {
		where = " (" + e.Colo + ")"
	}
	return Verdict{Level: "ok", Code: "edge", Title: fmt.Sprintf("Edge answers %d through Cloudflare%s", e.Status, where),
		Detail: "Cloudflare reached the origin for this path just now (or served it from cache).", Evidence: ev}, true
}

func (a *analysis) workingModes() []string {
	var out []string
	for _, m := range a.r.Modes {
		if m.Works == "yes" || m.Works == "risk" {
			out = append(out, m.Label)
		}
	}
	return out
}

func (a *analysis) workText() string {
	w := a.workingModes()
	if len(w) == 0 {
		return "No SSL/TLS mode would work until the origin is fixed (or reachable from here)."
	}
	return "Modes that would work: " + strings.Join(w, ", ") + "."
}

func inferFromEdge(e *Edge) string {
	switch e.Code() {
	case "525":
		return "The edge's 525 means a TLS handshake was attempted, so the zone is on Full or Full (strict)."
	case "526":
		return "The edge's 526 means the certificate is being validated, so the zone is on Full (strict) or Strict."
	}
	return ""
}

func (a *analysis) modeSummary() Verdict {
	r := a.r
	if r.SSLMode == "" {
		v := Verdict{Level: "info", Code: "mode", Title: "SSL/TLS mode unknown — every mode is assessed below",
			Detail: strings.TrimSpace("Give the zone's mode (--ssl-mode) or pull the customer's zone settings to judge the current one. " + a.workText() + " " + inferFromEdge(r.Edge))}
		if len(a.workingModes()) == 0 {
			v.Level = "warn"
		}
		return v
	}
	var cur ModePrediction
	for _, m := range r.Modes {
		if m.Current {
			cur = m
		}
	}
	n := len(a.probed())
	origins := "the origin"
	if n > 1 {
		origins = fmt.Sprintf("all %d origin IPs", n)
	}
	v := Verdict{Code: cur.Code, Modes: []string{cur.Label}, Evidence: []string{"Mode " + cur.Label + " — " + firstNonEmpty(r.SSLModeSource, "given")}}
	switch cur.Works {
	case "yes":
		v.Level, v.Title = "ok", fmt.Sprintf("%s should work with %s", cur.Label, origins)
	case "risk":
		v.Level, v.Title = "warn", fmt.Sprintf("%s works for now, with a risk: %s", cur.Label, codeText(cur.Code))
	case "unknown":
		v.Level, v.Title = "warn", fmt.Sprintf("%s: can't confirm from here", cur.Label)
		if cur.Code != "" {
			v.Title += " (" + codeText(cur.Code) + "?)"
		}
	default:
		v.Level, v.Title = "bad", fmt.Sprintf("%s will fail: %s", cur.Label, codeText(cur.Code))
		if r.Edge.healthy() {
			v.Level = "warn"
			v.Title = fmt.Sprintf("%s should fail with %s — yet the edge answers %d", cur.Label, codeText(cur.Code), r.Edge.Status)
		}
	}
	v.Detail = strings.TrimSuffix(cur.Reason, ".") + ". " + a.workText()
	if cur.Mode == "origin_pull" && r.Zone != nil && r.Zone.Plan != "" && !strings.Contains(strings.ToLower(r.Zone.Plan), "enterprise") {
		v.Evidence = append(v.Evidence, "Strict (SSL-only origin pull) is Enterprise only; the zone's plan is "+r.Zone.Plan+".")
	}
	return v
}

func (a *analysis) noOriginVerdict() Verdict {
	r := a.r
	v := Verdict{Level: "warn", Code: "no-origin", Title: "No origin IP to test — only the edge was checked",
		Detail: "Proxied DNS answers with Cloudflare's addresses, so the origin's IP isn't public. Paste the origin IP(s) — from the DNS record's content in the dashboard or from the hosting provider — or pull the customer's DNS and use it."}
	if len(r.Origins) > 0 {
		v.Detail = "Every IP given is a Cloudflare edge address, not an origin. " + v.Detail
	}
	if inf := inferFromEdge(r.Edge); inf != "" {
		v.Detail += " " + inf
	}
	return v
}

// Status is the history status: bad / warn / ok from the verdicts.
func (r *Result) Status() string {
	if r.Error != "" {
		return "bad"
	}
	st := "ok"
	for _, v := range r.Verdicts {
		switch v.Level {
		case "bad":
			return "bad"
		case "warn":
			st = "warn"
		}
	}
	return st
}

// Summary is a one-line history summary.
func (r *Result) Summary() string {
	if r.Error != "" {
		return r.Error
	}
	var parts []string
	switch e := r.Edge; {
	case e == nil:
	case e.Error != "":
		parts = append(parts, "edge unreachable")
	case e.ErrorCode != "" && e.ErrorCode != strconv.Itoa(e.Status):
		parts = append(parts, fmt.Sprintf("edge %d (%s)", e.Status, e.ErrorCode))
	default:
		parts = append(parts, fmt.Sprintf("edge %d", e.Status))
	}
	tested := 0
	for _, o := range r.Origins {
		if !o.Cloudflare {
			tested++
		}
	}
	if tested == 0 {
		return strings.Join(append(parts, "no origin IP tested"), " · ")
	}
	if r.SSLMode != "" {
		for _, m := range r.Modes {
			if !m.Current {
				continue
			}
			switch m.Works {
			case "yes":
				parts = append(parts, m.Label+": works")
			case "no":
				parts = append(parts, m.Label+": "+codeText(m.Code))
			case "risk":
				parts = append(parts, m.Label+": at risk ("+codeText(m.Code)+")")
			default:
				parts = append(parts, m.Label+": unconfirmed")
			}
		}
	} else {
		parts = append(parts, "mode unknown")
	}
	var works []string
	for _, m := range r.Modes {
		if m.Works == "yes" || m.Works == "risk" {
			works = append(works, m.Label)
		}
	}
	if len(works) > 0 {
		parts = append(parts, "works under "+strings.Join(works, ", "))
	} else {
		parts = append(parts, "no mode works")
	}
	parts = append(parts, fmt.Sprintf("%d origin IP(s)", tested))
	return strings.Join(parts, " · ")
}

func joinHostPort(ip string, port int) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + strconv.Itoa(port)
	}
	return ip + ":" + strconv.Itoa(port)
}
