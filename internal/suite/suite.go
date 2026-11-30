// Package suite defines saved test suites (requests + assertions) and runs them.
package suite

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// Suite is a named list of tests. Stored as <id>.json in the suites folder.
type Suite struct {
	ID          string    `json:"id" jsonschema:"slug used as file name; derived from name if empty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Defaults    Defaults  `json:"defaults,omitempty" jsonschema:"values applied to every test unless the test sets them"`
	Tests       []Test    `json:"tests"`
	CreatedBy   string    `json:"createdBy,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt,omitempty"`
}

// Defaults are merged into each test request.
type Defaults struct {
	BaseURL         string         `json:"baseUrl,omitempty" jsonschema:"prefix for test URLs that start with /"`
	Headers         []probe.Header `json:"headers,omitempty"`
	ResolveIP       string         `json:"resolveIp,omitempty"`
	HTTPVersion     string         `json:"httpVersion,omitempty"`
	Insecure        bool           `json:"insecure,omitempty"`
	FollowRedirects bool           `json:"followRedirects,omitempty"`
	TimeoutMs       int            `json:"timeoutMs,omitempty"`
}

// Test is one request plus expectations.
type Test struct {
	Name    string            `json:"name"`
	Request probe.RequestSpec `json:"request"`
	Expect  Expect            `json:"expect"`
	Skip    bool              `json:"skip,omitempty"`
}

// Expect lists assertions; all present assertions must pass.
type Expect struct {
	Status           []int          `json:"status,omitempty" jsonschema:"pass if final status is any of these"`
	StatusNot        []int          `json:"statusNot,omitempty" jsonschema:"fail if final status is any of these"`
	Headers          []HeaderExpect `json:"headers,omitempty"`
	BodyContains     []string       `json:"bodyContains,omitempty"`
	BodyNotContains  []string       `json:"bodyNotContains,omitempty"`
	BodyMatches      string         `json:"bodyMatches,omitempty" jsonschema:"regular expression"`
	CDN              string         `json:"cdn,omitempty" jsonschema:"expected CDN e.g. Cloudflare (case-insensitive substring)"`
	CacheStatus      string         `json:"cacheStatus,omitempty" jsonschema:"expected cache status substring e.g. HIT"`
	Blocked          *bool          `json:"blocked,omitempty" jsonschema:"true = expect a block/challenge, false = expect none"`
	BlockKind        string         `json:"blockKind,omitempty" jsonschema:"substring of detected block kind or code e.g. 1020 or Challenge"`
	Proto            string         `json:"proto,omitempty" jsonschema:"substring of protocol e.g. HTTP/2"`
	FinalURL         string         `json:"finalUrl,omitempty" jsonschema:"substring the final URL (after redirects) must contain"`
	Location         string         `json:"location,omitempty" jsonschema:"substring the Location header must contain"`
	MaxTotalMs       int            `json:"maxTotalMs,omitempty"`
	MaxTTFBMs        int            `json:"maxTtfbMs,omitempty"`
	MaxOriginMs      int            `json:"maxOriginMs,omitempty" jsonschema:"Cloudflare origin time (Server-Timing cfOrigin / origin dur) must be at most this; fails if the response has none"`
	MaxEdgeMs        int            `json:"maxEdgeMs,omitempty" jsonschema:"Cloudflare edge time (Server-Timing cfEdge / edge dur) must be at most this; fails if the response has none"`
	TLSMinVersion    string         `json:"tlsMinVersion,omitempty" jsonschema:"e.g. 1.2 or 1.3"`
	CertMinDays      int            `json:"certMinDays,omitempty" jsonschema:"leaf cert must have at least this many days left"`
	RemoteCloudflare *bool          `json:"remoteCloudflare,omitempty" jsonschema:"connected IP must (true) or must not (false) be a Cloudflare IP"`

	// Cloudflare edge assertions.
	Mitigated  string   `json:"mitigated,omitempty" jsonschema:"cf-mitigated header must contain this (case-insensitive), e.g. challenge"`
	Colo       []string `json:"colo,omitempty" jsonschema:"edge colo (from cf-ray) must be one of these IATA codes, e.g. [LHR, MAN]"`
	RayPresent *bool    `json:"rayPresent,omitempty" jsonschema:"a cf-ray header must (true) or must not (false) be present"`
}

// HeaderExpect asserts on one response header. With only Name set, the
// header must exist.
type HeaderExpect struct {
	Name     string `json:"name"`
	Absent   bool   `json:"absent,omitempty"`
	Equals   string `json:"equals,omitempty"`
	Contains string `json:"contains,omitempty"`
	Matches  string `json:"matches,omitempty" jsonschema:"regular expression"`
}

// Check is one evaluated assertion.
type Check struct {
	Desc   string `json:"desc"`
	Pass   bool   `json:"pass"`
	Actual string `json:"actual,omitempty"`
}

// TestResult is one test's outcome.
type TestResult struct {
	Name    string               `json:"name"`
	Pass    bool                 `json:"pass"`
	Skipped bool                 `json:"skipped,omitempty"`
	Checks  []Check              `json:"checks"`
	Status  int                  `json:"status"`
	CDN     string               `json:"cdn,omitempty"`
	RayID   string               `json:"rayId,omitempty"`
	Colo    string               `json:"colo,omitempty"`
	TotalMs float64              `json:"totalMs"`
	Error   string               `json:"error,omitempty"`
	Result  *probe.RequestResult `json:"result,omitempty"`
}

// Run is a suite execution.
type Run struct {
	SuiteID    string       `json:"suiteId"`
	SuiteName  string       `json:"suiteName"`
	StartedAt  time.Time    `json:"startedAt"`
	DurationMs float64      `json:"durationMs"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	Skipped    int          `json:"skipped"`
	Results    []TestResult `json:"results"`
}

// ApplyDefaults merges suite defaults into a test request.
func ApplyDefaults(d Defaults, r probe.RequestSpec) probe.RequestSpec {
	if d.BaseURL != "" && strings.HasPrefix(r.URL, "/") {
		r.URL = strings.TrimRight(d.BaseURL, "/") + r.URL
	} else if d.BaseURL != "" && r.URL == "" {
		r.URL = d.BaseURL
	}
	var hs []probe.Header
	for _, dh := range d.Headers {
		overridden := false
		for _, th := range r.Headers {
			if strings.EqualFold(th.Name, dh.Name) {
				overridden = true
			}
		}
		if !overridden {
			hs = append(hs, dh)
		}
	}
	r.Headers = append(hs, r.Headers...)
	if r.ResolveIP == "" {
		r.ResolveIP = d.ResolveIP
	}
	if r.HTTPVersion == "" || r.HTTPVersion == "auto" {
		if d.HTTPVersion != "" {
			r.HTTPVersion = d.HTTPVersion
		}
	}
	r.Insecure = r.Insecure || d.Insecure
	r.FollowRedirects = r.FollowRedirects || d.FollowRedirects
	if r.TimeoutMs == 0 {
		r.TimeoutMs = d.TimeoutMs
	}
	return r
}

// Execute runs every test in the suite.
func Execute(ctx context.Context, s Suite) *Run {
	run := &Run{SuiteID: s.ID, SuiteName: s.Name, StartedAt: time.Now(), Results: make([]TestResult, len(s.Tests))}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, t := range s.Tests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			run.Results[i] = RunTest(ctx, s.Defaults, t)
		}()
	}
	wg.Wait()
	for _, r := range run.Results {
		switch {
		case r.Skipped:
			run.Skipped++
		case r.Pass:
			run.Passed++
		default:
			run.Failed++
		}
	}
	run.DurationMs = float64(time.Since(run.StartedAt).Microseconds()) / 1000
	return run
}

// RunTest executes a single test.
func RunTest(ctx context.Context, d Defaults, t Test) TestResult {
	tr := TestResult{Name: t.Name}
	if t.Skip {
		tr.Skipped = true
		return tr
	}
	spec := ApplyDefaults(d, t.Request)
	res := probe.Do(ctx, spec)
	// keep stored results compact
	for i := range res.Hops {
		if len(res.Hops[i].Body) > 4096 {
			res.Hops[i].Body = res.Hops[i].Body[:4096]
			res.Hops[i].BodyTruncated = true
		}
	}
	tr.Result = res
	tr.Checks = Evaluate(t.Expect, res)
	hop := res.Final()
	if hop != nil {
		tr.Status, tr.CDN, tr.RayID, tr.Colo, tr.TotalMs = hop.Status, hop.Detect.CDN, hop.Detect.RayID, hop.Detect.Colo, hop.Timing.TotalMs
	}
	tr.Error = res.Error
	if res.Error != "" && hop != nil && (hop.Status == 0 || len(tr.Checks) == 0) {
		tr.Checks = append([]Check{{Desc: "request completes", Pass: false, Actual: res.Error}}, tr.Checks...)
	}
	tr.Pass = true
	for _, c := range tr.Checks {
		if !c.Pass {
			tr.Pass = false
		}
	}
	return tr
}

func tlsRank(v string) int {
	v = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(v)), "TLS")
	v = strings.TrimSpace(v)
	switch v {
	case "1.0", "1":
		return 10
	case "1.1":
		return 11
	case "1.2":
		return 12
	case "1.3":
		return 13
	}
	return 0
}

// Evaluate applies expectations to a result.
func Evaluate(e Expect, res *probe.RequestResult) []Check {
	var cs []Check
	add := func(pass bool, actual, f string, a ...any) {
		cs = append(cs, Check{Desc: fmt.Sprintf(f, a...), Pass: pass, Actual: actual})
	}
	hop := res.Final()
	if hop == nil {
		add(false, res.Error, "request completes")
		return cs
	}
	st := strconv.Itoa(hop.Status)
	if len(e.Status) > 0 {
		ok := false
		for _, s := range e.Status {
			ok = ok || s == hop.Status
		}
		add(ok, st, "status in %v", e.Status)
	}
	if len(e.StatusNot) > 0 {
		ok := true
		for _, s := range e.StatusNot {
			ok = ok && s != hop.Status
		}
		add(ok, st, "status not in %v", e.StatusNot)
	}
	for _, he := range e.Headers {
		var vals []string
		for _, h := range hop.Headers {
			if strings.EqualFold(h.Name, he.Name) {
				vals = append(vals, h.Value)
			}
		}
		v := strings.Join(vals, ", ")
		switch {
		case he.Absent:
			add(len(vals) == 0, v, "header %s absent", he.Name)
		case he.Equals != "":
			add(v == he.Equals, v, "header %s = %q", he.Name, he.Equals)
		case he.Contains != "":
			add(strings.Contains(strings.ToLower(v), strings.ToLower(he.Contains)), v, "header %s contains %q", he.Name, he.Contains)
		case he.Matches != "":
			re, err := regexp.Compile(he.Matches)
			if err != nil {
				add(false, err.Error(), "header %s matches /%s/", he.Name, he.Matches)
			} else {
				add(len(vals) > 0 && re.MatchString(v), v, "header %s matches /%s/", he.Name, he.Matches)
			}
		default:
			add(len(vals) > 0, v, "header %s present", he.Name)
		}
	}
	for _, s := range e.BodyContains {
		add(strings.Contains(hop.Body, s), clip(hop.Body), "body contains %q", s)
	}
	for _, s := range e.BodyNotContains {
		add(!strings.Contains(hop.Body, s), "", "body does not contain %q", s)
	}
	if e.BodyMatches != "" {
		re, err := regexp.Compile(e.BodyMatches)
		add(err == nil && re.MatchString(hop.Body), clip(hop.Body), "body matches /%s/", e.BodyMatches)
	}
	if e.CDN != "" {
		add(strings.Contains(strings.ToLower(hop.Detect.CDN), strings.ToLower(e.CDN)), hop.Detect.CDN, "CDN is %s", e.CDN)
	}
	if e.CacheStatus != "" {
		add(strings.Contains(strings.ToUpper(hop.Detect.CacheStatus), strings.ToUpper(e.CacheStatus)), hop.Detect.CacheStatus, "cache status %s", e.CacheStatus)
	}
	blocked := hop.Detect.Block != nil && hop.Detect.Block.Blocked
	kind := ""
	if hop.Detect.Block != nil {
		kind = hop.Detect.Block.Vendor + " " + hop.Detect.Block.Kind + " " + hop.Detect.Block.Code
	}
	if e.Blocked != nil {
		add(blocked == *e.Blocked, strings.TrimSpace(kind), "blocked = %v", *e.Blocked)
	}
	if e.BlockKind != "" {
		add(strings.Contains(strings.ToLower(kind), strings.ToLower(e.BlockKind)), strings.TrimSpace(kind), "block kind contains %q", e.BlockKind)
	}
	if e.Proto != "" {
		add(strings.Contains(strings.ToUpper(hop.Proto), strings.ToUpper(e.Proto)), hop.Proto, "protocol %s", e.Proto)
	}
	if e.FinalURL != "" {
		add(strings.Contains(hop.URL, e.FinalURL), hop.URL, "final URL contains %q", e.FinalURL)
	}
	if e.Location != "" {
		add(strings.Contains(hop.Location, e.Location), hop.Location, "Location contains %q", e.Location)
	}
	if e.MaxTotalMs > 0 {
		add(hop.Timing.TotalMs <= float64(e.MaxTotalMs), fmt.Sprintf("%.0fms", hop.Timing.TotalMs), "total ≤ %dms", e.MaxTotalMs)
	}
	if e.MaxTTFBMs > 0 {
		add(hop.Timing.FirstByteMs <= float64(e.MaxTTFBMs), fmt.Sprintf("%.0fms", hop.Timing.FirstByteMs), "TTFB ≤ %dms", e.MaxTTFBMs)
	}
	if e.MaxOriginMs > 0 {
		v := cfDur(hop, func(t *probe.CFTiming) *float64 { return t.OriginMs })
		add(v != nil && *v <= float64(e.MaxOriginMs), durActual(v, "cfOrigin"), "origin (Server-Timing) ≤ %dms", e.MaxOriginMs)
	}
	if e.MaxEdgeMs > 0 {
		v := cfDur(hop, func(t *probe.CFTiming) *float64 { return t.EdgeMs })
		add(v != nil && *v <= float64(e.MaxEdgeMs), durActual(v, "cfEdge"), "edge (Server-Timing) ≤ %dms", e.MaxEdgeMs)
	}
	if e.TLSMinVersion != "" {
		got := ""
		if hop.TLS != nil {
			got = hop.TLS.Version
		}
		add(tlsRank(got) >= tlsRank(e.TLSMinVersion) && got != "", got, "TLS ≥ %s", e.TLSMinVersion)
	}
	if e.CertMinDays > 0 {
		days := -9999
		if hop.TLS != nil && len(hop.TLS.Chain) > 0 {
			days = hop.TLS.Chain[0].DaysLeft
		}
		add(days >= e.CertMinDays, strconv.Itoa(days), "cert valid ≥ %d days", e.CertMinDays)
	}
	if e.RemoteCloudflare != nil {
		add(hop.RemoteIsCF == *e.RemoteCloudflare, hop.RemoteIP, "remote IP is Cloudflare = %v", *e.RemoteCloudflare)
	}
	return append(cs, evaluateEdge(e, hop)...)
}

func clip(s string) string {
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}
