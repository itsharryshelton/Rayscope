// Package exposure analyses whether a Cloudflare-fronted hostname can be
// reached directly, bypassing the edge. It is a defensive check: it tells an
// operator whether their origin is still protected if its IP becomes known
// (historical DNS, certificate transparency, SSRF, a leaked record), so they
// can lock the origin to Cloudflare IPs, enable Authenticated Origin Pulls or
// move to a Tunnel.
package exposure

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// Spec describes an exposure check for one hostname.
type Spec struct {
	Host      string   `json:"host" jsonschema:"hostname fronted by Cloudflare, e.g. www.example.com"`
	OriginIPs []string `json:"originIps,omitempty" jsonschema:"candidate origin IPs to test directly (from DNS records, historical data or CT); if empty only the edge is characterised"`
	Path      string   `json:"path,omitempty" jsonschema:"request path, default /"`
	TimeoutMs int      `json:"timeoutMs,omitempty"`

	// EdgePrefixes are extra CIDRs that are Cloudflare's edge for this
	// customer (BYOIP / Magic Transit / Spectrum); IPs in them get the
	// "cloudflare" verdict. The service fills them from the active customer.
	EdgePrefixes []string `json:"edgePrefixes,omitempty" jsonschema:"extra CIDRs to treat as Cloudflare edge (the customer's BYOIP / Magic Transit / Spectrum prefixes)"`
}

// OriginProbe is the result of hitting one candidate origin IP directly, with
// the correct Host/SNI, on HTTPS :443 and plain HTTP :80, and comparing it to
// the edge. The top-level response fields (Status, Server, CDN) describe the
// port that decided the verdict; Ports has both.
type OriginProbe struct {
	IP             string      `json:"ip"`
	IsCloudflare   bool        `json:"isCloudflare"`
	Reached        bool        `json:"reached"` // an HTTP response came back on :443 or :80
	Status         int         `json:"status,omitempty"`
	Server         string      `json:"server,omitempty"`
	CDN            string      `json:"cdn,omitempty"`
	ServesSiteBody bool        `json:"servesSiteBody"` // body matches the edge's on some port — the real origin answered
	CertCN         string      `json:"certCn,omitempty"`
	CertIssuer     string      `json:"certIssuer,omitempty"`
	CertMatchHost  *bool       `json:"certMatchesHost,omitempty"`
	OriginCA       bool        `json:"originCa,omitempty"` // Cloudflare Origin CA cert presented
	TLSError       string      `json:"tlsError,omitempty"`
	Verdict        string      `json:"verdict"` // exposed | reachable | inconclusive | unreachable | protected | cloudflare
	Detail         string      `json:"detail"`
	Error          string      `json:"error,omitempty"`
	Ports          []PortProbe `json:"ports,omitempty"` // per-port results: 443 (https) then 80 (http)
}

// PortProbe is one direct request to a candidate origin IP on one port.
type PortProbe struct {
	Port           int    `json:"port"`
	Scheme         string `json:"scheme"`  // https | http
	Reached        bool   `json:"reached"` // an HTTP response came back
	ViaCloudflare  bool   `json:"viaCloudflare,omitempty"`
	Status         int    `json:"status,omitempty"`
	Server         string `json:"server,omitempty"`
	CDN            string `json:"cdn,omitempty"`
	Location       string `json:"location,omitempty"` // redirect target, if any
	Title          string `json:"title,omitempty"`    // page <title> (untrusted)
	ServesSiteBody bool   `json:"servesSiteBody"`
	Parked         bool   `json:"parked,omitempty"` // looks like a registrar parking / domain-forwarding page
	Error          string `json:"error,omitempty"`  // why no HTTP response came back
}

// Result is the full exposure check.
type Result struct {
	Spec       Spec          `json:"spec"`
	StartedAt  time.Time     `json:"startedAt"`
	DurationMs float64       `json:"durationMs"`
	Host       string        `json:"host"`
	EdgeCDN    string        `json:"edgeCdn,omitempty"`
	EdgeStatus int           `json:"edgeStatus,omitempty"`
	BehindCF   bool          `json:"behindCloudflare"`
	Origins    []OriginProbe `json:"origins"`
	Exposed    bool          `json:"exposed"`
	Flags      []probe.Flag  `json:"flags,omitempty"`
	Error      string        `json:"error,omitempty"`
}

// Counts tallies per-IP verdicts. Tested excludes IPs that are Cloudflare's edge.
type Counts struct {
	Tested, Exposed, Reachable, Inconclusive, Unreachable, Protected, Cloudflare int
}

// Counts tallies the verdicts of r.Origins.
func (r *Result) Counts() Counts {
	var c Counts
	for _, o := range r.Origins {
		switch o.Verdict {
		case "cloudflare":
			c.Cloudflare++
			continue
		case "exposed":
			c.Exposed++
		case "reachable":
			c.Reachable++
		case "unreachable":
			c.Unreachable++
		case "protected":
			c.Protected++
		default:
			c.Inconclusive++
		}
		c.Tested++
	}
	return c
}

// Doer runs an HTTP request. probe.Do satisfies it; the service injects its
// history-recording version so the edge and origin probes also show up as runs.
type Doer func(ctx context.Context, spec probe.RequestSpec) *probe.RequestResult

// Analyse characterises the edge, then probes each candidate origin IP.
func Analyse(ctx context.Context, do Doer, spec Spec) *Result {
	t0 := time.Now()
	host := strings.TrimSpace(spec.Host)
	path := spec.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	res := &Result{Spec: spec, StartedAt: t0, Host: host, Origins: []OriginProbe{}}
	if host == "" {
		res.Error = "host is required"
		return res
	}
	url := "https://" + host + path

	edge := do(ctx, probe.RequestSpec{URL: url, TimeoutMs: spec.TimeoutMs})
	eh := edge.Final()
	if eh == nil {
		res.Error = "could not reach the edge for " + host
		if edge.Error != "" {
			res.Error += ": " + edge.Error
		}
		res.DurationMs = since(t0)
		return res
	}
	res.EdgeCDN = eh.Detect.CDN
	res.EdgeStatus = eh.Status
	res.BehindCF = eh.Detect.CDN == "Cloudflare" || eh.RemoteIsCF
	edgeBody := bodyFingerprint(eh)
	extraEdge, _ := probe.ParsePrefixes(spec.EdgePrefixes)

	for _, ip := range spec.OriginIPs {
		ip = strings.Trim(strings.TrimSpace(ip), "[]")
		if ip == "" {
			continue
		}
		res.Origins = append(res.Origins, probeOrigin(ctx, do, host, path, ip, edgeBody, res.BehindCF, spec.TimeoutMs, extraEdge))
	}
	for _, o := range res.Origins {
		if o.Verdict == "exposed" {
			res.Exposed = true
		}
	}
	res.Flags = flags(res)
	res.DurationMs = since(t0)
	return res
}

// probePort makes one request pinned to ip on scheme's default port, keeping
// the real Host (and SNI for https). It returns the final hop only if an HTTP
// response came back.
func probePort(ctx context.Context, do Doer, scheme string, port int, host, path, ip, edgeBody string, timeoutMs int) (PortProbe, *probe.Hop) {
	p := PortProbe{Port: port, Scheme: scheme}
	// Skip cert verify: origins commonly present an Origin CA cert not in the
	// public trust store. (Ignored for plain http.)
	r := do(ctx, probe.RequestSpec{URL: scheme + "://" + host + path, ResolveIP: ip, Insecure: scheme == "https", TimeoutMs: timeoutMs})
	hop := r.Final()
	// A hop with status 0 means the exchange never produced an HTTP response
	// (connection refused, reset, timeout, TLS failure).
	if hop == nil || hop.Status == 0 {
		p.Error = r.Error
		if hop != nil && hop.Error != "" {
			p.Error = hop.Error
		}
		if p.Error == "" {
			p.Error = "no HTTP response"
		}
		return p, nil
	}
	p.Reached = true
	p.ViaCloudflare = hop.Detect.CDN == "Cloudflare" || hop.RemoteIsCF
	p.Status = hop.Status
	p.Server = hop.Detect.Server
	p.CDN = hop.Detect.CDN
	p.Location = hop.Location
	p.Title = pageTitle(hop)
	p.ServesSiteBody = edgeBody != "" && bodyFingerprint(hop) == edgeBody
	p.Parked = looksParked(hop)
	return p, hop
}

func probeOrigin(ctx context.Context, do Doer, host, path, ip, edgeBody string, behindCF bool, timeoutMs int, extraEdge []netip.Prefix) OriginProbe {
	o := OriginProbe{IP: ip, IsCloudflare: probe.IsEdgeIP(ip, extraEdge)}
	if o.IsCloudflare {
		o.Verdict, o.Detail = "cloudflare", "This IP is in Cloudflare's ranges — it is the edge, not an origin."
		if !probe.IsCloudflareIP(ip) {
			o.Detail = "This IP is in the customer's Cloudflare edge prefixes (BYOIP / Magic Transit / Spectrum) — it is the edge, not an origin."
		}
		return o
	}
	// Both ports at once so a filtered IP costs one timeout, not two.
	var (
		tp, pp PortProbe
		thop   *probe.Hop
		wg     sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		pp, _ = probePort(ctx, do, "http", 80, host, path, ip, edgeBody, timeoutMs)
	}()
	tp, thop = probePort(ctx, do, "https", 443, host, path, ip, edgeBody, timeoutMs)
	wg.Wait()
	o.Ports = []PortProbe{tp, pp}
	o.Reached = tp.Reached || pp.Reached

	if thop != nil && thop.TLS != nil {
		if len(thop.TLS.Chain) > 0 {
			leaf := thop.TLS.Chain[0]
			o.CertCN = leaf.CommonName
			o.CertIssuer = firstNonEmpty(leaf.IssuerOrg, leaf.IssuerCN)
			o.CertMatchHost = leaf.MatchesHost
			o.OriginCA = leaf.OriginCA
		}
		if thop.TLS.VerifyError != "" {
			o.TLSError = thop.TLS.VerifyError
		}
	}
	if !tp.Reached && tlsFailure(tp.Error) {
		o.TLSError = tp.Error
	}

	direct443 := tp.Reached && !tp.ViaCloudflare
	direct80 := pp.Reached && !pp.ViaCloudflare
	o.ServesSiteBody = (direct443 && tp.ServesSiteBody) || (direct80 && pp.ServesSiteBody)
	certMatches := o.CertMatchHost != nil && *o.CertMatchHost

	var primary *PortProbe // the port whose response decided the verdict
	also80 := func() string {
		if !direct80 {
			return ""
		}
		return " Plain HTTP on :80 also answers directly (" + portSummary(pp) + ")."
	}
	switch {
	case direct443 && tp.ServesSiteBody:
		primary = &tp
		o.Verdict = "exposed"
		o.Detail = "Direct hit serves the same page as the edge — the origin answers off-Cloudflare. Anyone with this IP bypasses WAF, rate limits and bot management." + also80()
	case direct80 && pp.ServesSiteBody:
		primary = &pp
		o.Verdict = "exposed"
		o.Detail = "Plain HTTP on :80 direct to this IP serves the same page as the edge — the origin answers off-Cloudflare, unencrypted. Anyone with this IP bypasses WAF, rate limits and bot management."
	case direct443 && o.OriginCA:
		primary = &tp
		o.Verdict = "exposed"
		o.Detail = "Origin presents a Cloudflare Origin CA certificate for this host and answered directly — this is the origin, reachable without going through the edge." + also80()
	case direct443 && certMatches:
		primary = &tp
		o.Verdict = "exposed"
		o.Detail = fmt.Sprintf("Direct HTTPS returned %d with a certificate valid for %s — the origin is reachable off-Cloudflare.", tp.Status, host) + also80()
	case !direct443 && !direct80 && o.Reached:
		primary = &tp
		if !tp.Reached {
			primary = &pp
		}
		o.Verdict = "cloudflare"
		o.Detail = "Response came back through Cloudflare, not the origin directly."
	case direct443:
		primary = &tp
		o.Verdict = "inconclusive"
		o.Detail = fmt.Sprintf("Direct HTTPS answered (%d) but doesn't clearly match the site. Could be a shared host, load balancer or unrelated service on this IP.", tp.Status) + also80()
	case direct80:
		primary = &pp
		o.Verdict = "reachable"
		why443 := describeErr(tp.Error)
		if tp.Reached {
			why443 = "it answered through Cloudflare"
		}
		what := "with content that doesn't match the site (a default vhost, redirect or another service?)"
		if pp.Parked {
			what = "with what looks like a registrar parking / domain-forwarding page, not the site"
		}
		o.Detail = fmt.Sprintf("No direct HTTPS response on :443 (%s), but plain HTTP on :80 answered %s %s. "+
			"This IP is reachable off-Cloudflare, so it is not locked to Cloudflare's ranges. "+
			"If it is meant to be the origin, check what the DNS record points at; if it is the origin, firewall :80 too.",
			why443, portSummary(pp), what)
	default:
		o.Verdict = "unreachable"
		o.Error = "https :443: " + tp.Error + "; http :80: " + pp.Error
		if o.TLSError != "" {
			o.Detail = fmt.Sprintf("TLS on :443 failed before any HTTP response (likely not the origin for this host, or it rejects unknown SNI) and :80 didn't answer (%s). Not reachable from here on 443/80.", describeErr(pp.Error))
		} else {
			o.Detail = fmt.Sprintf("No HTTP response direct to this IP on :443 (%s) or :80 (%s). Not reachable from here on those ports — this alone doesn't prove the origin only admits Cloudflare's IP ranges.", describeErr(tp.Error), describeErr(pp.Error))
		}
	}
	if primary != nil {
		o.Status, o.Server, o.CDN = primary.Status, primary.Server, primary.CDN
	}
	if behindCF && o.Verdict == "exposed" {
		o.Detail += " Lock the origin firewall to Cloudflare's IP ranges, enable Authenticated Origin Pulls (mTLS), or front it with a Cloudflare Tunnel."
	}
	return o
}

func flags(r *Result) []probe.Flag {
	var fs []probe.Flag
	add := func(l, f string, a ...any) { fs = append(fs, probe.Flag{Level: l, Text: fmt.Sprintf(f, a...)}) }
	if r.BehindCF {
		add("info", "%s is served through Cloudflare", r.Host)
	} else if r.EdgeCDN != "" {
		add("info", "%s is served through %s (not Cloudflare)", r.Host, r.EdgeCDN)
	}
	edgeOriginErr := r.EdgeOriginError()
	if edgeOriginErr {
		add("warn", "Edge returns %d — Cloudflare isn't getting a good response from the origin, so direct responses can't be matched against the site's page", r.EdgeStatus)
	}
	c := r.Counts()
	switch {
	case r.Exposed:
		add("bad", "Origin reachable directly — Cloudflare can be bypassed")
	case c.Reachable+c.Inconclusive == 0 && c.Tested > 0:
		add("ok", "No tested IP answered directly on :443 or :80 from here")
	}
	for _, o := range r.Origins {
		switch {
		case o.Verdict == "inconclusive" && o.Reached:
			add("warn", "%s answered directly but didn't clearly match — worth a manual look", o.IP)
		case o.Verdict == "reachable":
			add("warn", "%s answers plain HTTP on :80 directly (no direct HTTPS on :443) — reachable off-Cloudflare", o.IP)
			if edgeOriginErr {
				add("info", "%s has no HTTPS listener: with SSL mode Full / Full (strict) Cloudflare connects to it on :443, which would explain the edge's %d", o.IP, r.EdgeStatus)
			}
		}
	}
	return fs
}

// EdgeOriginError reports whether the edge is Cloudflare returning one of its
// "couldn't get a good origin response" statuses (520-526, 530).
func (r *Result) EdgeOriginError() bool {
	s := r.EdgeStatus
	return r.BehindCF && ((s >= 520 && s <= 526) || s == 530)
}

// portSummary is a short "200 (server X, title "Y")" description of a port that answered.
func portSummary(p PortProbe) string {
	s := fmt.Sprint(p.Status)
	var bits []string
	if p.Location != "" {
		bits = append(bits, "→ "+p.Location)
	}
	if p.Server != "" {
		bits = append(bits, "server "+p.Server)
	}
	if p.Title != "" {
		bits = append(bits, fmt.Sprintf("title %q", p.Title))
	}
	if len(bits) > 0 {
		s += " (" + strings.Join(bits, ", ") + ")"
	}
	return s
}

// describeErr turns a dial/TLS error into a short reason.
func describeErr(e string) string {
	l := strings.ToLower(e)
	switch {
	case e == "":
		return "no response"
	case strings.Contains(l, "refused"):
		return "connection refused"
	case strings.Contains(l, "reset"):
		return "connection reset"
	case strings.Contains(l, "timeout") || strings.Contains(l, "timed out") || strings.Contains(l, "deadline exceeded"):
		return "timed out"
	case strings.Contains(l, "no route") || strings.Contains(l, "unreachable"):
		return "no route to host"
	case strings.Contains(l, "certificate") || strings.Contains(l, "tls") || strings.Contains(l, "handshake"):
		return "TLS handshake failed"
	}
	if r := []rune(e); len(r) > 120 {
		e = string(r[:120]) + "…"
	}
	return e
}

// tlsFailure reports a TLS-level failure (not a refused/timed-out connection).
func tlsFailure(e string) bool { return describeErr(e) == "TLS handshake failed" }

// bodyFingerprint is a cheap signature: length bucket + title + a prefix of the
// body text, enough to tell "same page" from "different service".
func bodyFingerprint(h *probe.Hop) string {
	if h == nil || !h.BodyIsText || h.Body == "" {
		return ""
	}
	b := h.Body
	if len(b) > 2048 {
		b = b[:2048]
	}
	return fmt.Sprintf("%d|%s", len(b), strings.Join(strings.Fields(strings.ToLower(b)), " "))
}

// pageTitle extracts the HTML <title>, whitespace-collapsed and capped.
func pageTitle(h *probe.Hop) string {
	if h == nil || !h.BodyIsText || h.Body == "" {
		return ""
	}
	b := h.Body
	if len(b) > 16384 {
		b = b[:16384]
	}
	lb := asciiLower(b) // same byte offsets as b
	i := strings.Index(lb, "<title")
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(lb[i:], '>')
	if j < 0 {
		return ""
	}
	start := i + j + 1
	k := strings.Index(lb[start:], "</title")
	if k < 0 {
		return ""
	}
	t := strings.Join(strings.Fields(b[start:start+k]), " ")
	if r := []rune(t); len(r) > 120 {
		t = string(r[:120]) + "…"
	}
	return t
}

// parkingMarkers are phrases seen on registrar parking / domain-forwarding pages.
var parkingMarkers = []string{
	"domain has been successfully registered",
	"this domain has been registered",
	"domain is parked",
	"parked domain",
	"parked free",
	"domain parking",
	"this domain is for sale",
	"this domain may be for sale",
	"buy this domain",
	"parkingcrew",
	"sedoparking",
	"bodis.com",
}

// looksParked is a heuristic for registrar parking / forwarding pages.
func looksParked(h *probe.Hop) bool {
	if strings.EqualFold(strings.TrimSpace(h.Detect.Server), "forwarding") {
		return true
	}
	if !h.BodyIsText || h.Body == "" {
		return false
	}
	b := h.Body
	if len(b) > 16384 {
		b = b[:16384]
	}
	b = strings.Join(strings.Fields(strings.ToLower(b)), " ")
	for _, m := range parkingMarkers {
		if strings.Contains(b, m) {
			return true
		}
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func since(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

// DescribeErr turns a dial/TLS error string into a short reason: "connection
// refused", "connection reset", "timed out", "no route to host", "TLS
// handshake failed", "no response" or the (clipped) error itself.
func DescribeErr(e string) string { return describeErr(e) }
