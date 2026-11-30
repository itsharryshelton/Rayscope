// Package diagnose explains Cloudflare 52x origin errors in one pass: it looks
// at what the edge returns for a hostname, then probes each origin IP directly
// (TCP :443 and :80, a TLS handshake with the real SNI, the certificate, plain
// HTTP and a timed HTTPS request) and predicts, for every SSL/TLS encryption
// mode, whether Cloudflare could reach the origin and which error a visitor
// would see if not (521, 522, 523, 524, 525, 526, a Flexible redirect loop).
//
// Every direct check runs from this machine, not from Cloudflare's network, so
// an origin that only admits Cloudflare's IP ranges legitimately refuses or
// times out here; the verdicts say so rather than claim a 521/522.
package diagnose

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/probe"
)

// Cloudflare's origin limits, from
// https://developers.cloudflare.com/fundamentals/reference/connection-limits/
// (checked 2026-11-05).
const (
	// ProxyReadTimeout: no HTTP response from the origin within this → 524
	// (configurable on Enterprise zones only, up to 6,000 s).
	ProxyReadTimeout = 125 * time.Second
	// TCPConnectTimeout: TCP connection to the origin not established → 522.
	TCPConnectTimeout = 19 * time.Second
	// ExpiryWarnDays: an origin certificate expiring sooner than this is
	// flagged as an upcoming 526 under Full (strict).
	ExpiryWarnDays = 14
)

const (
	defaultSlow    = 30 * time.Second
	defaultTimeout = 10 * time.Second
	maxTargets     = 32
)

// Spec says what to diagnose.
type Spec struct {
	Host         string   `json:"host" jsonschema:"hostname (or URL) served through Cloudflare, e.g. www.example.com"`
	Path         string   `json:"path,omitempty" jsonschema:"request path, default /"`
	OriginIPs    []string `json:"originIps,omitempty" jsonschema:"origin IPs to test directly; if empty, taken from the active (or given) customer's pulled DNS"`
	FromCustomer bool     `json:"fromCustomer,omitempty" jsonschema:"also add origin IPs from the customer's pulled DNS even when originIps is given"`
	Customer     string   `json:"customer,omitempty" jsonschema:"customer id whose pulled DNS and zone settings to use; defaults to the active customer"`
	SSLMode      string   `json:"sslMode,omitempty" jsonschema:"the zone's SSL/TLS mode: off, flexible, full, strict (= Full (strict)) or origin_pull (= Strict, SSL-only origin pull); default from the customer's pulled zone settings"`
	SlowMs       int      `json:"slowMs,omitempty" jsonschema:"how long to wait for the origin's (and edge's) response when timing it, ms; default 30000, max 125000 (Cloudflare's 524 limit)"`
	TimeoutMs    int      `json:"timeoutMs,omitempty" jsonschema:"TCP connect and TLS handshake timeout per origin IP, ms; default 10000"`
	HTTPSPort    int      `json:"httpsPort,omitempty" jsonschema:"origin HTTPS port, default 443"`
	HTTPPort     int      `json:"httpPort,omitempty" jsonschema:"origin HTTP port, default 80"`
}

// Normalize fills defaults: the host may be given as a URL (its path is used
// when Path is empty), the SSL mode accepts dashboard names, and the timing
// cap is clamped to Cloudflare's 524 limit.
func Normalize(s Spec) (Spec, error) {
	h := strings.TrimSpace(s.Host)
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil || u.Hostname() == "" {
			return s, fmt.Errorf("invalid host %q", s.Host)
		}
		if s.Path == "" && u.Path != "" {
			s.Path = u.Path
			if u.RawQuery != "" {
				s.Path += "?" + u.RawQuery
			}
		}
		h = u.Hostname()
	} else {
		if i := strings.IndexAny(h, "/?"); i >= 0 {
			if s.Path == "" && h[i] == '/' {
				s.Path = h[i:]
			}
			h = h[:i]
		}
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
	}
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if h == "" {
		return s, errors.New("host is required")
	}
	if strings.ContainsAny(h, " \t\r\n\"'<>\\") {
		return s, fmt.Errorf("invalid host %q", s.Host)
	}
	s.Host = h
	s.Path = strings.TrimSpace(s.Path)
	if s.Path == "" {
		s.Path = "/"
	}
	if !strings.HasPrefix(s.Path, "/") {
		s.Path = "/" + s.Path
	}
	m, ok := CanonicalMode(s.SSLMode)
	if !ok {
		return s, fmt.Errorf("unknown SSL/TLS mode %q (use off, flexible, full, strict or origin_pull)", s.SSLMode)
	}
	s.SSLMode = m
	if s.SlowMs <= 0 {
		s.SlowMs = int(defaultSlow / time.Millisecond)
	}
	s.SlowMs = min(s.SlowMs, int(ProxyReadTimeout/time.Millisecond))
	if s.TimeoutMs <= 0 {
		s.TimeoutMs = int(defaultTimeout / time.Millisecond)
	}
	s.TimeoutMs = min(s.TimeoutMs, 60000)
	if s.HTTPSPort <= 0 || s.HTTPSPort > 65535 {
		s.HTTPSPort = 443
	}
	if s.HTTPPort <= 0 || s.HTTPPort > 65535 {
		s.HTTPPort = 80
	}
	var ips []string
	for _, ip := range s.OriginIPs {
		for _, f := range strings.FieldsFunc(ip, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
			if f = strings.Trim(f, "[]"); f != "" {
				ips = append(ips, f)
			}
		}
	}
	s.OriginIPs = ips
	return s, nil
}

// ZoneInfo is what the customer's pulled snapshot says about the zone that
// serves the host.
type ZoneInfo struct {
	Name           string     `json:"name,omitempty"`
	Plan           string     `json:"plan,omitempty"`
	SSL            string     `json:"ssl,omitempty"` // API value: off | flexible | full | strict | origin_pull
	AlwaysUseHTTPS string     `json:"alwaysUseHttps,omitempty"`
	MinTLS         string     `json:"minTlsVersion,omitempty"`
	AOP            *bool      `json:"aop,omitempty"` // zone-level Authenticated Origin Pulls
	Customer       string     `json:"customer,omitempty"`
	PulledAt       *time.Time `json:"pulledAt,omitempty"`
}

// Target is one origin address to probe and where it came from.
type Target struct {
	IP     string `json:"ip"`
	Source string `json:"source,omitempty"`
}

// Input is a normalised Spec plus the context the service resolved for it.
type Input struct {
	Spec    Spec
	Zone    *ZoneInfo
	Targets []Target
	Notes   []string
	// EdgePrefixes are the customer's own Cloudflare edge ranges (BYOIP,
	// Magic Transit, Spectrum); addresses in them count as Cloudflare, not origin.
	EdgePrefixes []netip.Prefix
}

// Env runs the probes. The service passes history-recording versions of
// Request and TLS so each probe shows up as its own run.
type Env struct {
	Request  func(ctx context.Context, spec probe.RequestSpec) *probe.RequestResult // default probe.Do
	TLS      func(ctx context.Context, spec probe.TLSSpec) *probe.TLSResult         // default probe.InspectTLS
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)      // default net.Dialer
	Roots    *x509.CertPool                                                         // public roots; nil = system
	OriginCA *x509.CertPool                                                         // nil = embedded Cloudflare Origin CA roots
	Now      func() time.Time
}

func (e *Env) fill() {
	if e.Request == nil {
		e.Request = probe.Do
	}
	if e.TLS == nil {
		e.TLS = probe.InspectTLS
	}
	if e.Dial == nil {
		e.Dial = (&net.Dialer{}).DialContext
	}
	if e.Now == nil {
		e.Now = time.Now
	}
}

// Edge is what the Cloudflare edge returned for https://host/path.
type Edge struct {
	URL        string  `json:"url"`
	Status     int     `json:"status,omitempty"`
	CDN        string  `json:"cdn,omitempty"`
	Cloudflare bool    `json:"cloudflare"`
	RayID      string  `json:"rayId,omitempty"`
	Colo       string  `json:"colo,omitempty"`
	ColoName   string  `json:"coloName,omitempty"`
	ErrorCode  string  `json:"errorCode,omitempty"` // Cloudflare error code on the page (521, 1016…)
	ErrorText  string  `json:"errorText,omitempty"`
	BlockKind  string  `json:"blockKind,omitempty"`
	Server     string  `json:"server,omitempty"`
	RemoteIP   string  `json:"remoteIp,omitempty"`
	TTFBMs     float64 `json:"ttfbMs,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// OriginError reports whether the edge returned one of Cloudflare's
// "couldn't get a good response from the origin" statuses.
func (e *Edge) OriginError() bool {
	return e != nil && e.Cloudflare && isOriginErrStatus(e.Status)
}

// Code is the 52x/530 status (or the 1xxx code shown with a 530) as a string.
func (e *Edge) Code() string {
	if !e.OriginError() {
		return ""
	}
	return strconv.Itoa(e.Status)
}

// healthy: Cloudflare answered with something other than an origin error.
func (e *Edge) healthy() bool {
	return e != nil && e.Cloudflare && e.Error == "" && e.Status > 0 && !isOriginErrStatus(e.Status)
}

func isOriginErrStatus(s int) bool { return (s >= 520 && s <= 526) || s == 530 }

// PortCheck is a TCP connect to one origin port.
type PortCheck struct {
	Port  int     `json:"port"`
	State string  `json:"state"` // open | refused | timeout | unreachable | reset | error
	Ms    float64 `json:"ms,omitempty"`
	Error string  `json:"error,omitempty"`
}

// Open reports whether the connection was accepted.
func (p PortCheck) Open() bool { return p.State == "open" }

// TLSCheck is the TLS handshake with the origin, using the real SNI.
type TLSCheck struct {
	Port               int        `json:"port"`
	SNI                string     `json:"sni"`
	OK                 bool       `json:"ok"`
	Version            string     `json:"version,omitempty"`
	Cipher             string     `json:"cipher,omitempty"`
	KeyExchange        string     `json:"keyExchange,omitempty"`
	ALPN               string     `json:"alpn,omitempty"`
	HandshakeMs        float64    `json:"handshakeMs,omitempty"`
	ClientCertRequired bool       `json:"clientCertRequired,omitempty"` // origin demands a client certificate (mTLS / AOP)
	Error              string     `json:"error,omitempty"`
	Cert               *CertCheck `json:"cert,omitempty"`
	CertError          string     `json:"certError,omitempty"`
}

// HTTPCheck is a GET to the origin pinned to one IP, keeping Host (and SNI).
type HTTPCheck struct {
	URL                string  `json:"url"`
	Port               int     `json:"port"`
	Status             int     `json:"status,omitempty"`
	Location           string  `json:"location,omitempty"`
	RedirectsToHTTPS   bool    `json:"redirectsToHttps,omitempty"` // Location is https:// on the same host
	Server             string  `json:"server,omitempty"`
	TTFBMs             float64 `json:"ttfbMs,omitempty"`
	TotalMs            float64 `json:"totalMs,omitempty"`
	CapMs              int     `json:"capMs"`
	TimedOut           bool    `json:"timedOut,omitempty"`
	ClientCertRequired bool    `json:"clientCertRequired,omitempty"`
	Error              string  `json:"error,omitempty"`
}

// Answered reports whether an HTTP response came back.
func (h *HTTPCheck) Answered() bool { return h != nil && h.Status > 0 }

// Origin is everything probed for one origin IP.
type Origin struct {
	IP         string           `json:"ip"`
	Source     string           `json:"source,omitempty"`
	Cloudflare bool             `json:"cloudflare,omitempty"` // a Cloudflare edge IP: not probed
	Private    bool             `json:"private,omitempty"`    // private / reserved address
	TCP        []PortCheck      `json:"tcp,omitempty"`        // HTTPS port, then HTTP port
	TLS        *TLSCheck        `json:"tls,omitempty"`
	HTTP       *HTTPCheck       `json:"http,omitempty"`  // plain HTTP (the Off / Flexible path)
	HTTPS      *HTTPCheck       `json:"https,omitempty"` // HTTPS (the Full / Full (strict) path)
	Modes      []ModePrediction `json:"modes,omitempty"`
}

func (o *Origin) port(i int) PortCheck {
	if i < len(o.TCP) {
		return o.TCP[i]
	}
	return PortCheck{State: "error"}
}

// ModePrediction says whether Cloudflare could reach the origin(s) under one
// SSL/TLS mode, and the error visitors would see if not.
type ModePrediction struct {
	Mode    string `json:"mode"`  // API value
	Label   string `json:"label"` // dashboard name
	Current bool   `json:"current,omitempty"`
	Works   string `json:"works"` // yes | risk | unknown | no
	Code    string `json:"code,omitempty"`
	Reason  string `json:"reason"`
}

// Verdict is one conclusion, worst first in Result.Verdicts.
type Verdict struct {
	Level    string   `json:"level"`          // ok | info | warn | bad
	Code     string   `json:"code,omitempty"` // 520–526, 530, loop, mtls, private…
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	IP       string   `json:"ip,omitempty"`    // the origin IP it concerns
	Modes    []string `json:"modes,omitempty"` // SSL/TLS modes (labels) it applies to
}

// Result is a full origin diagnosis.
type Result struct {
	Spec          Spec             `json:"spec"`
	StartedAt     time.Time        `json:"startedAt"`
	DurationMs    float64          `json:"durationMs"`
	Host          string           `json:"host"`
	Path          string           `json:"path"`
	Edge          *Edge            `json:"edge,omitempty"`
	Zone          *ZoneInfo        `json:"zone,omitempty"`
	SSLMode       string           `json:"sslMode,omitempty"` // effective mode (API value), "" = unknown
	SSLModeLabel  string           `json:"sslModeLabel,omitempty"`
	SSLModeSource string           `json:"sslModeSource,omitempty"`
	Origins       []Origin         `json:"origins"`
	Modes         []ModePrediction `json:"modes"`
	Verdicts      []Verdict        `json:"verdicts"`
	Notes         []string         `json:"notes,omitempty"`
	Error         string           `json:"error,omitempty"`
}

// ThisMachineNote is attached to every diagnosis that probes an origin.
const ThisMachineNote = "Direct origin checks run from this machine, not from Cloudflare's network. " +
	"An origin firewall that only admits Cloudflare's IP ranges will legitimately refuse or time out here — that is expected, not proof of a 521/522."

// Run diagnoses in.Spec (already normalised) against in.Targets.
func Run(ctx context.Context, env Env, in Input) *Result {
	env.fill()
	spec := in.Spec
	t0 := env.Now()
	res := &Result{Spec: spec, StartedAt: t0, Host: spec.Host, Path: spec.Path, Zone: in.Zone, Origins: []Origin{}, Notes: append([]string{}, in.Notes...)}
	if spec.Host == "" {
		res.Error = "host is required"
		return res
	}
	switch {
	case spec.SSLMode != "":
		res.SSLMode, res.SSLModeSource = spec.SSLMode, "given"
	case in.Zone != nil && in.Zone.SSL != "":
		if m, ok := CanonicalMode(in.Zone.SSL); ok && m != "" {
			res.SSLMode = m
			res.SSLModeSource = "zone setting"
			if in.Zone.Customer != "" {
				res.SSLModeSource += " (customer " + in.Zone.Customer
				if in.Zone.PulledAt != nil {
					res.SSLModeSource += ", pulled " + in.Zone.PulledAt.UTC().Format("2006-01-02 15:04 MST")
				}
				res.SSLModeSource += ")"
			}
		}
	}
	res.SSLModeLabel = ModeLabel(res.SSLMode)

	targets := dedupeTargets(in.Targets)
	if len(targets) > maxTargets {
		res.Notes = append(res.Notes, fmt.Sprintf("Only the first %d of %d origin IPs were tested.", maxTargets, len(targets)))
		targets = targets[:maxTargets]
	}
	res.Origins = make([]Origin, len(targets))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res.Edge = checkEdge(ctx, env, spec)
	}()
	sem := make(chan struct{}, 4)
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res.Origins[i] = probeOrigin(ctx, env, spec, t, in.EdgePrefixes)
		}()
	}
	wg.Wait()
	for _, o := range res.Origins {
		if !o.Cloudflare {
			res.Notes = append(res.Notes, ThisMachineNote)
			break
		}
	}

	analyse(res)
	res.DurationMs = float64(env.Now().Sub(t0).Microseconds()) / 1000
	return res
}

func dedupeTargets(ts []Target) []Target {
	seen := map[string]bool{}
	var out []Target
	for _, t := range ts {
		ip := strings.Trim(strings.TrimSpace(t.IP), "[]")
		if a, err := netip.ParseAddr(ip); err == nil {
			ip = a.Unmap().String()
		}
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		t.IP = ip
		out = append(out, t)
	}
	return out
}

func checkEdge(ctx context.Context, env Env, spec Spec) *Edge {
	u := "https://" + hostForURL(spec.Host) + spec.Path
	e := &Edge{URL: u}
	r := env.Request(ctx, probe.RequestSpec{URL: u, TimeoutMs: spec.SlowMs, HTTPVersion: "auto"})
	hop := r.Final()
	if hop == nil || hop.Status == 0 {
		e.Error = firstNonEmpty(r.Error, "no response")
		if hop != nil && hop.Error != "" {
			e.Error = hop.Error
		}
		return e
	}
	d := hop.Detect
	e.Status, e.CDN, e.Server = hop.Status, d.CDN, d.Server
	e.Cloudflare = d.CDN == "Cloudflare" || hop.RemoteIsCF
	e.RayID, e.Colo, e.ColoName = d.RayID, d.Colo, d.ColoName
	e.RemoteIP, e.TTFBMs = hop.RemoteIP, hop.Timing.FirstByteMs
	if b := d.Block; b != nil {
		e.ErrorCode, e.BlockKind, e.ErrorText = b.Code, b.Kind, b.Detail
	}
	if e.ErrorCode == "" && e.OriginError() {
		e.ErrorCode = strconv.Itoa(e.Status)
	}
	if e.ErrorText == "" && e.ErrorCode != "" {
		e.ErrorText = probe.CFErrorText(e.ErrorCode)
	}
	return e
}

func probeOrigin(ctx context.Context, env Env, spec Spec, t Target, edge []netip.Prefix) Origin {
	o := Origin{IP: t.IP, Source: t.Source}
	if probe.IsEdgeIP(t.IP, edge) {
		o.Cloudflare = true
		return o
	}
	o.Private = isReserved(t.IP)
	timeout := time.Duration(spec.TimeoutMs) * time.Millisecond
	o.TCP = make([]PortCheck, 2)
	var wg sync.WaitGroup
	for i, port := range []int{spec.HTTPSPort, spec.HTTPPort} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.TCP[i] = dialCheck(ctx, env, t.IP, port, timeout)
		}()
	}
	wg.Wait()

	if o.TCP[1].Open() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.HTTP = httpCheck(ctx, env, spec, "http", t.IP)
		}()
	}
	if o.TCP[0].Open() {
		o.TLS = tlsCheck(ctx, env, spec, t.IP)
		if o.TLS.OK {
			o.HTTPS = httpCheck(ctx, env, spec, "https", t.IP)
			if o.HTTPS.ClientCertRequired {
				o.TLS.ClientCertRequired = true
			}
		}
	}
	wg.Wait()
	return o
}

func dialCheck(ctx context.Context, env Env, ip string, port int, timeout time.Duration) PortCheck {
	pc := PortCheck{Port: port}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t0 := time.Now()
	c, err := env.Dial(dctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	pc.Ms = float64(time.Since(t0).Microseconds()) / 1000
	if err == nil {
		_ = c.Close()
		pc.State = "open"
		return pc
	}
	pc.Error = err.Error()
	pc.State = dialState(err)
	return pc
}

// dialState classifies a failed TCP connect.
func dialState(err error) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "timeout"
	}
	switch exposure.DescribeErr(err.Error()) {
	case "connection refused":
		return "refused"
	case "timed out":
		return "timeout"
	case "no route to host":
		return "unreachable"
	case "connection reset":
		return "reset"
	}
	return "error"
}

func tlsCheck(ctx context.Context, env Env, spec Spec, ip string) *TLSCheck {
	tc := &TLSCheck{Port: spec.HTTPSPort, SNI: spec.Host}
	r := env.TLS(ctx, probe.TLSSpec{Host: spec.Host, Port: spec.HTTPSPort, ResolveIP: ip, SNI: spec.Host, TimeoutMs: spec.TimeoutMs})
	tc.HandshakeMs = r.HandshakeMs
	if n := r.Negotiated; n != nil {
		tc.Version, tc.Cipher, tc.KeyExchange, tc.ALPN = n.Version, n.Cipher, n.KeyExchange, n.ALPN
		if len(n.Chain) > 0 {
			cc, err := checkCert(n.Chain, spec.Host, certEnv{roots: env.Roots, originCA: env.OriginCA, now: env.Now()})
			tc.Cert = cc
			if err != nil {
				tc.CertError = err.Error()
			}
		}
	}
	if r.Error != "" {
		tc.Error = r.Error
		tc.ClientCertRequired = clientCertError(r.Error)
	} else {
		tc.OK = true
	}
	return tc
}

// cfVisitorHeaders are what Cloudflare adds when proxying an HTTPS visitor,
// so an origin that honours them (instead of redirecting) is judged fairly.
var cfVisitorHeaders = []probe.Header{
	{Name: "X-Forwarded-Proto", Value: "https"},
	{Name: "CF-Visitor", Value: `{"scheme":"https"}`},
}

func httpCheck(ctx context.Context, env Env, spec Spec, scheme, ip string) *HTTPCheck {
	port := spec.HTTPPort
	if scheme == "https" {
		port = spec.HTTPSPort
	}
	hostPort := hostForURL(spec.Host)
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		hostPort = net.JoinHostPort(spec.Host, strconv.Itoa(port))
	}
	u := scheme + "://" + hostPort + spec.Path
	hc := &HTTPCheck{URL: u, Port: port, CapMs: spec.SlowMs}
	r := env.Request(ctx, probe.RequestSpec{URL: u, ResolveIP: ip, Insecure: scheme == "https", TimeoutMs: spec.SlowMs,
		HTTPVersion: "1.1", Headers: append([]probe.Header{}, cfVisitorHeaders...)})
	hop := r.Final()
	if hop == nil || hop.Status == 0 {
		hc.Error = firstNonEmpty(r.Error, "no HTTP response")
		if hop != nil && hop.Error != "" {
			hc.Error = hop.Error
		}
		hc.TimedOut = exposure.DescribeErr(hc.Error) == "timed out"
		hc.ClientCertRequired = clientCertError(hc.Error)
		return hc
	}
	hc.Status, hc.Location, hc.Server = hop.Status, hop.Location, hop.Detect.Server
	hc.TTFBMs, hc.TotalMs = hop.Timing.FirstByteMs, hop.Timing.TotalMs
	if hop.Status >= 300 && hop.Status < 400 && hop.Location != "" {
		if l, err := url.Parse(hop.Location); err == nil && strings.EqualFold(l.Scheme, "https") && strings.EqualFold(l.Hostname(), spec.Host) {
			hc.RedirectsToHTTPS = true
		}
	}
	// nginx with ssl_verify_client completes the handshake, then answers 400.
	if hop.Status == 400 && strings.Contains(strings.ToLower(hop.Body), "no required ssl certificate was sent") {
		hc.ClientCertRequired = true
	}
	return hc
}

// clientCertError: the origin aborted because no client certificate was sent.
func clientCertError(e string) bool {
	l := strings.ToLower(e)
	return strings.Contains(l, "certificate required") || strings.Contains(l, "bad certificate")
}

var reservedPrefixes = func() []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "100::/64", "2001:db8::/32"} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// isReserved: an address Cloudflare can't reach over the Internet (private,
// CGNAT, link-local, documentation, …). Loopback is left out: nobody runs an
// origin there, and tests do.
func isReserved(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return false
	}
	if a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func hostForURL(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}
