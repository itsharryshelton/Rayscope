package cfcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Cloudflare Trace (request tracer): POST /accounts/{id}/request-tracer/trace
// runs a simulated request through a zone's CURRENT configuration and returns
// which rules match in each phase. It is a POST only because the simulated
// request travels in the body; it changes no configuration, and Rayscope
// always sets skip_response so nothing is sent to the origin. Cloudflare
// classes it as a read permission (Request Tracer Read).
//
// It is the second and last exception to GET-only (after verifiedQuery) and
// is deliberately narrow: the body is built only from TraceRequest's typed,
// validated fields (no raw JSON), written to a temp file in the customer's
// working directory, passed as --body=@file, and sent only after a --dry-run
// shows a POST to exactly traceAPI for the customer's account carrying
// exactly that body.

// TraceRequest is the request to simulate.
type TraceRequest struct {
	URL           string        `json:"url" jsonschema:"absolute http(s) URL whose host is in one of the customer's zones"`
	Method        string        `json:"method,omitempty" jsonschema:"GET (default), HEAD, POST, PUT, PATCH, DELETE or OPTIONS"`
	Protocol      string        `json:"protocol,omitempty" jsonschema:"HTTP/1.0, HTTP/1.1 (default), HTTP/2 or HTTP/3"`
	Headers       []TraceHeader `json:"headers,omitempty" jsonschema:"request headers; only common client headers are allowed (user-agent, accept, accept-language, referer, origin, content-type, sec-fetch-*, …); no cookies or credentials"`
	Country       string        `json:"country,omitempty" jsonschema:"visitor country as a 2-letter ISO code, e.g. GB (T1 = Tor)"`
	BotScore      int           `json:"botScore,omitempty" jsonschema:"bot score 1-99 to simulate (1 = automated); 0 = not set"`
	SkipChallenge bool          `json:"skipChallenge,omitempty" jsonschema:"evaluate as if challenges were passed, to see rules after a challenge"`
}

// TraceHeader is one simulated request header.
type TraceHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// TraceSpec is a simulation plus where to run it.
type TraceSpec struct {
	Options              // AccountID and Dir are required
	Request TraceRequest // validated by build before anything runs
	Zones   []string     // zone names the URL's host must belong to (the customer's zones)
}

// TraceResult is what the tracer reported.
type TraceResult struct {
	Request    TraceRequest `json:"request"`
	Zone       string       `json:"zone,omitempty"`
	AccountID  string       `json:"accountId,omitempty"`
	Outcome    string       `json:"outcome"` // blocked | challenged | redirected | allowed | unknown | error
	Level      string       `json:"level"`   // bad | warn | info | ok
	Title      string       `json:"title"`
	Acting     *TraceStep   `json:"acting,omitempty"`   // first matched rule with a terminating action
	Matched    []TraceStep  `json:"matched,omitempty"`  // matched rules in evaluation order (no children)
	Confirms   []string     `json:"confirms,omitempty"` // Ray lookup candidates this simulation matched (rule ids)
	StatusCode int          `json:"statusCode,omitempty"`
	Steps      []TraceStep  `json:"steps,omitempty"` // the tracer's full tree
	Note       string       `json:"note"`
	Source     *RaySource   `json:"source"`
	StartedAt  time.Time    `json:"startedAt"`
	DurationMs float64      `json:"durationMs"`
	Error      string       `json:"error,omitempty"`
}

// TraceStep is one node of the tracer's output (a phase, ruleset or rule).
type TraceStep struct {
	Type        string      `json:"type,omitempty"`
	Name        string      `json:"name,omitempty"`
	StepName    string      `json:"stepName,omitempty"`
	Description string      `json:"description,omitempty"`
	Expression  string      `json:"expression,omitempty"`
	Action      string      `json:"action,omitempty"`
	Kind        string      `json:"kind,omitempty"`
	Matched     bool        `json:"matched,omitempty"`
	Phase       string      `json:"phase,omitempty"`  // the phase this step belongs to
	RuleID      string      `json:"ruleId,omitempty"` // step_name when it is a rule id
	Steps       []TraceStep `json:"steps,omitempty"`
}

// TraceNote is the caveat shown with every simulation.
const TraceNote = "Simulation with Cloudflare's request tracer against the zone's CURRENT configuration, which may differ from the configuration when a past request was made. It matches rules only: it does not model IP reputation (Security Level), Bot Fight Mode or rate-limit counters. Nothing was sent to the origin and no configuration was changed."

const traceHint = "Request tracing needs the customer's account id and a token with Request Tracer Read on the account (cf scope request-tracer.read)."

var (
	traceAPI = regexp.MustCompile(`^https://api\.cloudflare\.com/client/v4/accounts/[a-f0-9]{32}/request-tracer/trace$`)
	// traceFileArg is the only form the body argument may take: a temp file
	// created by verifiedTrace in the customer's working directory.
	traceFileArg = regexp.MustCompile(`^--body=@trace-[0-9]+\.json$`)
	hostName     = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	urlChars     = regexp.MustCompile(`^[\x21-\x7e]+$`)
	headerValue  = regexp.MustCompile(`^[\x20-\x7e]*$`)
	headerName   = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	countryCode  = regexp.MustCompile(`^(?:[A-Z]{2}|T1)$`)
)

// TraceMethods are the methods a simulation may use.
var TraceMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

var traceProtocols = map[string]string{
	"http/1.0": "HTTP/1.0", "1.0": "HTTP/1.0", "http/1.1": "HTTP/1.1", "1.1": "HTTP/1.1",
	"http/2": "HTTP/2", "2": "HTTP/2", "h2": "HTTP/2", "http/3": "HTTP/3", "3": "HTTP/3", "h3": "HTTP/3",
}

// TraceHeaderAllow lists the headers a simulation may set: what browsers and
// common clients send, and what WAF expressions usually test. Cookies and
// credentials are excluded on purpose.
var TraceHeaderAllow = []string{
	"user-agent", "accept", "accept-language", "accept-encoding", "referer", "origin", "content-type",
	"x-requested-with", "cache-control", "pragma", "dnt", "upgrade-insecure-requests",
	"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
}

// Ports Cloudflare proxies HTTP(S) on.
var cfHTTPPorts = map[string]bool{"80": true, "443": true, "8080": true, "8443": true, "8880": true, "2052": true, "2053": true,
	"2082": true, "2083": true, "2086": true, "2087": true, "2095": true, "2096": true}

const (
	maxTraceURL     = 2048
	maxTraceHeaders = 16
	maxHeaderValue  = 512
)

// traceBody is exactly what is sent. skip_response is always true.
type traceBody struct {
	URL          string            `json:"url"`
	Method       string            `json:"method"`
	Protocol     string            `json:"protocol,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Context      *traceContext     `json:"context,omitempty"`
	SkipResponse bool              `json:"skip_response"`
}

type traceContext struct {
	BotScore      int          `json:"bot_score,omitempty"`
	Geoloc        *traceGeoloc `json:"geoloc,omitempty"`
	SkipChallenge bool         `json:"skip_challenge,omitempty"`
}

type traceGeoloc struct {
	ISOCode string `json:"iso_code"`
}

// CheckTraceRequest validates a simulation without running it and returns
// the zone (from zones) its host belongs to.
func CheckTraceRequest(req TraceRequest, zones []string) (string, error) {
	_, zone, err := req.build(zones)
	return zone, err
}

// TraceHost returns the lower-case host of a simulation URL, or "".
func TraceHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// build validates the request and turns it into the body to send.
func (t TraceRequest) build(zones []string) (traceBody, string, error) {
	var b traceBody
	raw := strings.TrimSpace(t.URL)
	switch {
	case raw == "":
		return b, "", errors.New("a URL to simulate is required")
	case len(raw) > maxTraceURL:
		return b, "", fmt.Errorf("URL is longer than %d characters", maxTraceURL)
	case !urlChars.MatchString(raw):
		return b, "", errors.New("URL may only contain printable ASCII without spaces (percent-encode the rest)")
	case strings.Contains(raw, "#"):
		return b, "", errors.New("URL may not contain a fragment (#)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return b, "", fmt.Errorf("invalid URL: %v", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return b, "", fmt.Errorf("URL scheme must be http or https, not %q", u.Scheme)
	}
	if u.User != nil {
		return b, "", errors.New("URL may not contain credentials")
	}
	host := strings.ToLower(u.Hostname())
	if !hostName.MatchString(host) {
		return b, "", fmt.Errorf("URL host %q must be a hostname in one of the customer's zones", u.Hostname())
	}
	if p := u.Port(); p != "" && !cfHTTPPorts[p] {
		return b, "", fmt.Errorf("port %s is not one Cloudflare proxies HTTP on", p)
	}
	zone := ""
	for _, z := range zones {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if z != "" && (host == z || strings.HasSuffix(host, "."+z)) && len(z) > len(zone) {
			zone = z
		}
	}
	if zone == "" {
		if len(zones) == 0 {
			return b, "", errors.New("no zones are known for this customer; pull the customer's Cloudflare account first")
		}
		return b, "", fmt.Errorf("%s is not in the customer's zones (%s)", host, strings.Join(clipList(zones, 8), ", "))
	}
	u.Scheme, u.Host = scheme, strings.ToLower(u.Host)
	b.URL = u.String()

	b.Method = strings.ToUpper(strings.TrimSpace(t.Method))
	if b.Method == "" {
		b.Method = "GET"
	}
	if !contains(TraceMethods, b.Method) {
		return b, "", fmt.Errorf("method %q is not allowed (use one of %s)", t.Method, strings.Join(TraceMethods, ", "))
	}
	b.Protocol = "HTTP/1.1"
	if p := strings.ToLower(strings.TrimSpace(t.Protocol)); p != "" {
		if b.Protocol = traceProtocols[p]; b.Protocol == "" {
			return b, "", fmt.Errorf("protocol %q is not allowed (HTTP/1.0, HTTP/1.1, HTTP/2 or HTTP/3)", t.Protocol)
		}
	}
	if len(t.Headers) > maxTraceHeaders {
		return b, "", fmt.Errorf("at most %d headers", maxTraceHeaders)
	}
	for _, h := range t.Headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		val := strings.TrimSpace(h.Value)
		switch {
		case !headerName.MatchString(name):
			return b, "", fmt.Errorf("invalid header name %q", h.Name)
		case !contains(TraceHeaderAllow, name):
			return b, "", fmt.Errorf("header %q can't be simulated (allowed: %s)", h.Name, strings.Join(TraceHeaderAllow, ", "))
		case len(val) > maxHeaderValue:
			return b, "", fmt.Errorf("header %s is longer than %d characters", name, maxHeaderValue)
		case !headerValue.MatchString(val):
			return b, "", fmt.Errorf("header %s may only contain printable ASCII", name)
		case b.Headers[name] != "":
			return b, "", fmt.Errorf("header %s given twice", name)
		}
		if b.Headers == nil {
			b.Headers = map[string]string{}
		}
		b.Headers[name] = val
	}
	ctx := &traceContext{SkipChallenge: t.SkipChallenge}
	if c := strings.ToUpper(strings.TrimSpace(t.Country)); c != "" {
		if !countryCode.MatchString(c) {
			return b, "", fmt.Errorf("country %q must be a 2-letter ISO code such as GB", t.Country)
		}
		ctx.Geoloc = &traceGeoloc{ISOCode: c}
	}
	if t.BotScore != 0 {
		if t.BotScore < 1 || t.BotScore > 99 {
			return b, "", fmt.Errorf("bot score %d must be between 1 and 99", t.BotScore)
		}
		ctx.BotScore = t.BotScore
	}
	if ctx.Geoloc != nil || ctx.BotScore != 0 || ctx.SkipChallenge {
		b.Context = ctx
	}
	b.SkipResponse = true
	return b, zone, nil
}

// request reports the normalised request a body was built from.
func (b traceBody) request() TraceRequest {
	t := TraceRequest{URL: b.URL, Method: b.Method, Protocol: b.Protocol}
	keys := make([]string, 0, len(b.Headers))
	for k := range b.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Headers = append(t.Headers, TraceHeader{Name: k, Value: b.Headers[k]})
	}
	if c := b.Context; c != nil {
		t.BotScore, t.SkipChallenge = c.BotScore, c.SkipChallenge
		if c.Geoloc != nil {
			t.Country = c.Geoloc.ISOCode
		}
	}
	return t
}

// Trace simulates a request through the zone's current configuration.
func (r *Runner) Trace(ctx context.Context, spec TraceSpec) *TraceResult {
	t0 := time.Now()
	src := &RaySource{Key: "requestTrace", Name: "Request tracer · simulation", Command: "cf request-tracers traces create"}
	res := &TraceResult{Request: spec.Request, AccountID: spec.AccountID, Note: TraceNote, Source: src, StartedAt: t0, Outcome: "error", Level: "bad"}
	defer func() { res.DurationMs = float64(time.Since(t0).Microseconds()) / 1000 }()
	body, zone, err := spec.Request.build(spec.Zones)
	if err != nil {
		src.Status, src.Detail = "skipped", "refused: "+err.Error()
		res.Title, res.Error = "Simulation refused", err.Error()
		return res
	}
	res.Request, res.Zone = body.request(), zone
	out, err := r.verifiedTrace(ctx, spec.Options, body)
	if err != nil {
		failSource(src, err, traceHint)
		res.Title, res.Error = "Simulation failed", src.Detail
		return res
	}
	sc, steps, err := parseTrace(out)
	if err != nil {
		src.Status, src.Detail = "error", err.Error()
		res.Title, res.Error = "Simulation failed", err.Error()
		return res
	}
	res.StatusCode, res.Steps = sc, steps
	res.Matched = matchedSteps(steps)
	res.Outcome, res.Level, res.Title, res.Acting = traceOutcome(steps, res.Matched)
	src.Status = "found"
	src.Detail = fmt.Sprintf("%d step(s) traced, %d matched rule(s).", countSteps(steps), len(res.Matched))
	return res
}

// verifiedTrace sends a request-tracer simulation. The body (already
// validated by TraceRequest.build) goes to a temp file in the customer's
// working directory; a --dry-run must show a POST to exactly traceAPI for
// this account, carrying exactly that body, before the real call is made.
func (r *Runner) verifiedTrace(ctx context.Context, o Options, body traceBody) ([]byte, error) {
	if !hexID.MatchString(o.AccountID) {
		return nil, errors.New("request tracing needs the customer's account id (set it on the customer)")
	}
	if !body.SkipResponse {
		return nil, errors.New("refusing a trace that would forward the request to the origin")
	}
	if o.Dir == "" {
		return nil, errors.New("request tracing needs a working directory")
	}
	want, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(o.Dir, "trace-*.json")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(want)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, werr
	}
	arg := "--body=@" + filepath.Base(f.Name())
	if !traceFileArg.MatchString(arg) {
		return nil, fmt.Errorf("refusing unexpected trace body argument %q", arg)
	}
	args := []string{"request-tracers", "traces", "create", arg}
	b, err := r.Run(ctx, o, append(append([]string{}, args...), "--dry-run")...)
	if err != nil {
		return nil, err
	}
	var dr struct {
		Method string          `json:"method"`
		URL    string          `json:"url"`
		Body   json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(b, &dr); err != nil || dr.Method == "" {
		return nil, errors.New("cf request-tracers traces create: could not verify the request (no dry-run shown)")
	}
	if !strings.EqualFold(dr.Method, "POST") || !traceAPI.MatchString(dr.URL) {
		return nil, fmt.Errorf("refusing cf request-tracers traces create: it sends %s %s, not a request trace", dr.Method, dr.URL)
	}
	if !strings.Contains(dr.URL, "/accounts/"+o.AccountID+"/") {
		return nil, fmt.Errorf("refusing cf request-tracers traces create: it targets %s, not the customer's account", dr.URL)
	}
	if !sameJSON(dr.Body, want) {
		return nil, errors.New("refusing cf request-tracers traces create: the dry-run body differs from the simulation Rayscope built")
	}
	return r.Run(ctx, o, args...)
}

// sameJSON reports whether two JSON documents are equal as values.
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return bytes.Equal(ja, jb)
}

// parseTrace reads the tracer's result ({status_code, trace:[…]}, possibly
// still wrapped in an API envelope).
func parseTrace(b []byte) (int, []TraceStep, error) {
	var v map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(b), &v); err != nil {
		return 0, nil, fmt.Errorf("cf request-tracers traces create: unexpected output: %s", clip(string(b), 200))
	}
	if inner := obj(v["result"]); inner != nil {
		v = inner
	}
	sc := 0
	if f, ok := v["status_code"].(float64); ok {
		sc = int(f)
	}
	return sc, traceSteps(v["trace"], "", 0), nil
}

func traceSteps(x any, phase string, depth int) []TraceStep {
	items, _ := x.([]any)
	if depth > 8 || len(items) == 0 {
		return nil
	}
	var out []TraceStep
	for _, it := range items {
		m := obj(it)
		if m == nil {
			continue
		}
		s := TraceStep{Type: str(m["type"]), Name: str(m["name"]), StepName: str(m["step_name"]), Description: str(m["description"]),
			Expression: str(m["expression"]), Action: str(m["action"]), Kind: str(m["kind"])}
		s.Matched, _ = m["matched"].(bool)
		if id := strings.ToLower(s.StepName); hexID.MatchString(id) && s.Type != "ruleset" && s.Type != "phase" {
			s.RuleID = id
		}
		p := phase
		if p == "" || s.Type == "phase" {
			p = firstNonEmptyStr(s.StepName, s.Name, s.Type)
		}
		s.Phase = p
		s.Steps = traceSteps(m["trace"], p, depth+1)
		out = append(out, s)
	}
	return out
}

func countSteps(steps []TraceStep) int {
	n := len(steps)
	for _, s := range steps {
		n += countSteps(s.Steps)
	}
	return n
}

// matchedSteps flattens the matched rules, in evaluation order.
func matchedSteps(steps []TraceStep) []TraceStep {
	var out []TraceStep
	var walk func([]TraceStep)
	walk = func(ss []TraceStep) {
		for _, s := range ss {
			isRule := s.Type == "rule" || (len(s.Steps) == 0 && (s.Action != "" || s.Expression != ""))
			if s.Matched && isRule {
				c := s
				c.Steps = nil
				out = append(out, c)
			}
			walk(s.Steps)
		}
	}
	walk(steps)
	return out
}

// tracePhaseNames describes the tracer's phases.
var tracePhaseNames = map[string]string{
	"http_request_firewall_custom":    "WAF custom rule",
	"http_request_firewall_managed":   "WAF managed rule",
	"http_ratelimit":                  "rate limiting rule",
	"http_request_sbfm":               "Super Bot Fight Mode rule",
	"ddos_l7":                         "HTTP DDoS rule",
	"http_request_dynamic_redirect":   "single redirect rule",
	"http_request_redirect":           "redirect rule",
	"http_request_transform":          "URL rewrite rule",
	"http_request_late_transform":     "request header rule",
	"http_request_origin":             "origin rule",
	"http_request_cache_settings":     "cache rule",
	"http_config_settings":            "configuration rule",
	"http_response_headers_transform": "response header rule",
}

// TracePhaseName describes a tracer phase, e.g. "WAF custom rule".
func TracePhaseName(p string) string {
	if n := tracePhaseNames[strings.ToLower(p)]; n != "" {
		return n
	}
	if p == "" {
		return "rule"
	}
	return p + " rule"
}

// traceOutcome says what the simulated request would meet: the first
// matched rule with a terminating action decides.
func traceOutcome(steps, matched []TraceStep) (outcome, level, title string, acting *TraceStep) {
	if len(steps) == 0 {
		return "unknown", "info", "The tracer returned no steps for this request", nil
	}
	for i := range matched {
		m := matched[i]
		name := TracePhaseName(m.Phase) + " “" + firstNonEmptyStr(m.Description, m.Name, m.RuleID, m.StepName) + "”"
		switch fam := actionFamily(m.Action); {
		case fam == "block":
			return "blocked", "bad", "Would be blocked by " + name, &m
		case fam != "":
			return "challenged", "warn", "Would be challenged (" + challengeName(fam) + ") by " + name, &m
		case strings.Contains(normAction(m.Action), "redirect"):
			return "redirected", "info", "Would be redirected by " + name, &m
		}
	}
	if len(matched) == 0 {
		return "allowed", "ok", "No rule matched: nothing would block or challenge this request", nil
	}
	return "allowed", "ok", fmt.Sprintf("%d rule(s) matched; none would block or challenge this request", len(matched)), nil
}

func clipList(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	return append(append([]string{}, xs[:n]...), fmt.Sprintf("+%d more", len(xs)-n))
}
