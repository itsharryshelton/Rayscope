package cfcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// RaySpec says which request to look up.
type RaySpec struct {
	Options
	RayID string    // as shown on an error page or in cf-ray, e.g. 8f1a2b3c4d5e6f70-LHR
	Zone  string    // zone id, zone name or a hostname in the zone; "" = search the whole account (needs AccountID)
	Hours int       // how far back analytics searches; default 168 (7 days), max 720
	Zones []RayZone // zones already known from a pull, so names resolve without a call
	Now   time.Time // zero = time.Now(); for tests

	NoChanges     bool          // skip the account audit log source (auditlog.go)
	ChangesBefore time.Duration // audit log window before the request time; default 24h
	ChangesAfter  time.Duration // and after it; default 1h
}

// RayZone identifies the zone a request was for.
type RayZone struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Plan      string `json:"plan,omitempty"`
	AccountID string `json:"accountId,omitempty"`
}

// RayResult is everything the cf CLI could find about one Ray ID.
type RayResult struct {
	Input      string    `json:"input"`
	RayID      string    `json:"rayId"`
	Colo       string    `json:"colo,omitempty"`
	ColoName   string    `json:"coloName,omitempty"`
	Zone       RayZone   `json:"zone"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	StartedAt  time.Time `json:"startedAt"`
	DurationMs float64   `json:"durationMs"`

	Verdict      RayVerdict        `json:"verdict"`
	Request      *RayRequest       `json:"request,omitempty"`
	Events       []RayEvent        `json:"events,omitempty"`     // security events for this ray (Log Explorer firewall_events)
	Rules        []RayRule         `json:"rules,omitempty"`      // rules the logs name, with their definitions
	Candidates   []RayRule         `json:"candidates,omitempty"` // zone rules with the same action, when no log names the rule
	Settings     map[string]string `json:"settings,omitempty"`   // zone security settings that can block or challenge
	Sources      []*RaySource      `json:"sources"`
	Flags        []probe.Flag      `json:"flags,omitempty"`
	Notes        []string          `json:"notes,omitempty"`
	DashboardURL string            `json:"dashboardUrl,omitempty"`
	Error        string            `json:"error,omitempty"`
	Changes      *ChangesResult    `json:"changes,omitempty"`    // account audit log around the request (auditlog.go)
	Simulation   *TraceResult      `json:"simulation,omitempty"` // request-tracer run against the current config (raysim.go)
}

// RaySource is one place the Ray ID was looked for.
type RaySource struct {
	Key     string           `json:"key"` // analytics | logpull | logExplorer | firewallEvents | auditLogs
	Name    string           `json:"name"`
	Command string           `json:"command"`
	Status  string           `json:"status"` // found | not_found | unavailable | error | skipped
	Detail  string           `json:"detail,omitempty"`
	Hint    string           `json:"hint,omitempty"`
	Rows    []map[string]any `json:"rows,omitempty"`
}

func (s *RaySource) found() bool { return s != nil && s.Status == "found" && len(s.Rows) > 0 }

func firstRow(s *RaySource) map[string]any {
	if s.found() {
		return s.Rows[0]
	}
	return nil
}

const (
	defaultRayHours = 168
	maxRayHours     = 720 // analytics retention is 31 days; stay inside it
	maxRulesetReads = 12
)

var (
	rayPattern = regexp.MustCompile(`^([0-9a-fA-F]{16})(?:-([A-Za-z]{3}))?$`)
	// argSQL is what a query may contain when passed as a cf argument: the
	// templates below need nothing else, and it excludes characters cmd.exe
	// or a shell would interpret.
	argSQL = regexp.MustCompile(`^[A-Za-z0-9 _.,*='-]+$`)
	// fileSQL is what a query written to a body file may contain (adds the
	// comparison operators and timestamp colons Log Explorer filters need).
	fileSQL      = regexp.MustCompile(`^[A-Za-z0-9 _.,*='<>:-]+$`)
	analyticsAPI = regexp.MustCompile(`^https://api\.cloudflare\.com/client/v4/analytics/sql$`)
	explorerAPI  = regexp.MustCompile(`^https://api\.cloudflare\.com/client/v4/zones/[a-f0-9]{32}/logs/explorer/query/sql$`)
)

// ParseRayID normalises a Ray ID ("8f1a2b3c4d5e6f70-LHR", "Ray ID: …",
// "cf-ray: …") to 16 lowercase hex digits plus the colo suffix, if any.
func ParseRayID(s string) (id, colo string, err error) {
	s = strings.Trim(strings.TrimSpace(s), "`'\"")
	if i := strings.LastIndexAny(s, ": \t"); i >= 0 {
		s = strings.TrimSpace(s[i+1:])
	}
	m := rayPattern.FindStringSubmatch(s)
	if m == nil {
		return "", "", fmt.Errorf("%q is not a Ray ID (expected 16 hex characters, optionally with a -COLO suffix, e.g. 8f1a2b3c4d5e6f70-LHR)", s)
	}
	return strings.ToLower(m[1]), strings.ToUpper(m[2]), nil
}

// RayLookup gathers what the cf CLI can read about one Ray ID: the request in
// HTTP analytics, the Logpull record (Enterprise), the Log Explorer request
// and security events (add-on), the rules involved and the zone settings that
// can block or challenge. Each source reports its own status; one failing
// (often for plan or permission reasons) doesn't stop the others.
func (r *Runner) RayLookup(ctx context.Context, spec RaySpec) *RayResult {
	t0 := time.Now()
	res := &RayResult{Input: spec.RayID, StartedAt: t0, Sources: []*RaySource{}}
	defer func() { res.DurationMs = float64(time.Since(t0).Microseconds()) / 1000 }()

	id, colo, err := ParseRayID(spec.RayID)
	if err != nil {
		res.Error = err.Error()
		res.Verdict = RayVerdict{Outcome: "error", Level: "bad", Title: "Invalid Ray ID", Detail: err.Error()}
		return res
	}
	res.RayID, res.Colo, res.ColoName = id, colo, probe.ColoName(colo)
	now := spec.Now
	if now.IsZero() {
		now = time.Now()
	}
	hours := spec.Hours
	if hours <= 0 {
		hours = defaultRayHours
	}
	if hours > maxRayHours {
		hours = maxRayHours
	}
	res.Until = now.UTC().Truncate(time.Second)
	res.Since = res.Until.Add(-time.Duration(hours) * time.Hour)
	o := spec.Options

	// Find the zone: named, or (with an account) whichever zone analytics
	// recorded the ray against.
	var analytics *RaySource
	var zone *RayZone
	if strings.TrimSpace(spec.Zone) == "" {
		if o.AccountID == "" {
			res.Error = "a zone is required (or set the customer's account id to search every zone in the account)"
		} else {
			analytics = r.rayAnalytics(ctx, o, "--scope-account", o.AccountID, id, res.Since, res.Until)
			if zid := str(lowerKeys(firstRow(analytics))["zonetag"]); analytics.found() && !hexID.MatchString(zid) {
				res.Error = "found the Ray ID in the account's analytics, but not which zone served it; give the zone"
				res.Sources = append(res.Sources, analytics)
			} else if analytics.found() {
				if zone, err = r.resolveZone(ctx, o, zid, spec.Zones); err != nil {
					res.Notes = append(res.Notes, "zone details: "+err.Error())
					zone = &RayZone{ID: zid, AccountID: o.AccountID}
				}
			} else {
				res.Error = "Ray ID not found in the account's HTTP analytics; give the zone to also check its logs"
				if analytics.Status != "not_found" {
					res.Error = "account-wide analytics search failed (" + analytics.Detail + "); give the zone"
				}
				res.Sources = append(res.Sources, analytics)
			}
		}
	} else if zone, err = r.resolveZone(ctx, o, spec.Zone, spec.Zones); err != nil {
		if hexID.MatchString(strings.ToLower(strings.TrimSpace(spec.Zone))) {
			res.Notes = append(res.Notes, "zone details: "+err.Error())
			zone = &RayZone{ID: strings.ToLower(strings.TrimSpace(spec.Zone)), AccountID: o.AccountID}
		} else {
			res.Error = err.Error()
		}
	}
	if res.Error != "" {
		res.Verdict = RayVerdict{Outcome: "error", Level: "bad", Title: "Lookup failed", Detail: res.Error}
		return res
	}
	res.Zone = *zone
	if res.Zone.AccountID != "" && res.Zone.Name != "" {
		res.DashboardURL = fmt.Sprintf("https://dash.cloudflare.com/%s/%s/security/events", res.Zone.AccountID, res.Zone.Name)
	}

	// Phase 1: independent reads.
	var (
		mu       sync.Mutex
		logpull  *RaySource
		explorer = map[string]bool{}
		expErr   error
		rulesets []rulesetMeta
		rsErr    error
	)
	res.Settings = map[string]string{}
	g := newGroup(6)
	if analytics == nil {
		g.run(func() { analytics = r.rayAnalytics(ctx, o, "--scope-zone", zone.ID, id, res.Since, res.Until) })
	}
	g.run(func() { logpull = r.rayLogpull(ctx, o, zone.ID, id) })
	g.run(func() { explorer, expErr = r.explorerDatasets(ctx, o, zone.ID) })
	g.run(func() { rulesets, rsErr = r.listRulesets(ctx, o, zone.ID) })
	for _, sid := range []string{"security_level", "browser_check"} {
		g.run(func() {
			var v struct {
				Value any `json:"value"`
			}
			if r.getJSON(ctx, o, &v, "zones", "settings", "get", sid, "--zone", zone.ID) == nil {
				mu.Lock()
				res.Settings[sid] = settingString(v.Value)
				mu.Unlock()
			}
		})
	}
	g.run(func() {
		var bm map[string]any
		if r.getJSON(ctx, o, &bm, "bot-management", "get", "--zone", zone.ID) != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, k := range []string{"fight_mode", "sbfm_definitely_automated", "sbfm_likely_automated", "sbfm_verified_bots", "ai_bots_protection"} {
			if v, ok := bm[k]; ok && v != nil {
				res.Settings["bot_management."+k] = onOff(v)
			}
		}
	})
	g.wait()

	// Phase 2: Log Explorer, narrowed to the minutes around the request when
	// analytics found it.
	reqSrc := &RaySource{Key: "logExplorer", Name: "Log Explorer · http_requests", Command: "cf logs query"}
	fwSrc := &RaySource{Key: "firewallEvents", Name: "Log Explorer · firewall_events", Command: "cf logs query"}
	if expErr != nil {
		for _, s := range []*RaySource{reqSrc, fwSrc} {
			failSource(s, expErr, explorerHint)
		}
	} else {
		since, until := res.Since, res.Until
		if analytics.found() {
			row := lowerKeys(analytics.Rows[0])
			if t, ok := parseTime(firstNonEmptyStr(str(row["timestamp"]), str(row["datetime"]))); ok {
				since, until = maxTime(since, t.Add(-15*time.Minute)), minTime(until, t.Add(15*time.Minute))
			}
		}
		qs := []struct {
			src     *RaySource
			dataset string
			sql     string
		}{
			{reqSrc, "http_requests", fmt.Sprintf("SELECT * FROM http_requests WHERE RayID = '%s' AND EdgeStartTimestamp >= '%s' AND EdgeStartTimestamp <= '%s' LIMIT 10", id, ts(since), ts(until))},
			{fwSrc, "firewall_events", fmt.Sprintf("SELECT * FROM firewall_events WHERE RayID = '%s' AND Datetime >= '%s' AND Datetime <= '%s' LIMIT 50", id, ts(since), ts(until))},
		}
		for _, q := range qs {
			if !explorer[q.dataset] {
				q.src.Status, q.src.Detail, q.src.Hint = "skipped", "the "+q.dataset+" dataset is not enabled in Log Explorer for this zone", explorerHint
				continue
			}
			g.run(func() {
				b, err := r.explorerQuery(ctx, o, zone.ID, q.sql)
				if err != nil {
					failSource(q.src, err, explorerHint)
					return
				}
				setRows(q.src, parseRows(b))
			})
		}
		g.wait()
	}
	res.Sources = append(res.Sources, analytics, logpull, reqSrc, fwSrc)

	// Phase 3: merge, then explain with the rules involved.
	res.Request = mergeRequest(reqSrc, logpull, analytics)
	res.Events = firewallEvents(fwSrc)
	res.Rules, res.Candidates = r.rayRules(ctx, o, zone.ID, res.Request, res.Events, rulesets)
	if rsErr != nil {
		res.Notes = append(res.Notes, "could not list the zone's rulesets: "+rsErr.Error())
	}
	res.Verdict = explain(res.Request, res.Events, res.Rules)
	if res.Verdict.Outcome == "not_found" {
		res.Verdict = notFoundVerdict(res.Verdict, res.Sources)
	}
	if len(res.Rules) == 0 {
		res.Verdict.Detail = sentences(res.Verdict.Detail, likelyRule(res.Candidates))
	}
	res.Flags = rayFlags(res)
	res.Notes = append(res.Notes, rayNotes(res)...)
	if len(res.Settings) == 0 {
		res.Settings = nil
	}
	r.rayChanges(ctx, o, spec, now, res)
	return res
}

const (
	analyticsHint = "HTTP analytics needs a token with Analytics Read on the zone. Fields beyond the basics depend on the plan."
	logpullHint   = "Logpull is Enterprise-only, needs log retention turned on for the zone, and a token with Logs Read."
	explorerHint  = "Log Explorer is a paid add-on; the http_requests and firewall_events datasets must be enabled for the zone, and the token needs Logs Read."
)

// rayAnalytics looks the ray up in the Analytics SQL dataset events.httpRequests.
// SELECT * returns only the columns the plan/token may read.
func (r *Runner) rayAnalytics(ctx context.Context, o Options, scopeFlag, scopeID, ray string, since, until time.Time) *RaySource {
	src := &RaySource{Key: "analytics", Name: "HTTP analytics · events.httpRequests", Command: "cf sql query"}
	sql := fmt.Sprintf("SELECT * FROM events.httpRequests WHERE rayId = '%s' LIMIT 20 FORMAT JSON", ray)
	b, err := r.analyticsQuery(ctx, o, sql, scopeFlag, scopeID, "--time-since", ts(since), "--time-until", ts(until))
	if err != nil {
		failSource(src, err, analyticsHint)
		return src
	}
	var out struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		src.Status, src.Detail = "error", "unexpected output: "+clip(string(b), 200)
		return src
	}
	setRows(src, out.Data)
	if src.Status == "not_found" {
		src.Detail = fmt.Sprintf("no request with this Ray ID between %s and %s. Analytics lags a few minutes, and busy zones are sampled.", ts(since), ts(until))
	}
	return src
}

// rayLogpull reads the request from Logpull by Ray ID. The default field set
// is tried first (it fails fast on zones without Logpull); when it works, the
// full field list is requested.
func (r *Runner) rayLogpull(ctx context.Context, o Options, zoneID, ray string) *RaySource {
	src := &RaySource{Key: "logpull", Name: "Logpull · logs/rayids", Command: "cf logs rayid get"}
	base := []string{"logs", "rayid", "get", ray, "--zone", zoneID, "--timestamps", "rfc3339"}
	b, err := r.Run(ctx, o, base...)
	if err != nil {
		failSource(src, err, logpullHint)
		return src
	}
	rows := parseRows(b)
	if len(rows) > 0 {
		if fb, err := r.Run(ctx, o, "logs", "received", "fields", "get", "--zone", zoneID); err == nil {
			var fields map[string]any
			if json.Unmarshal(fb, &fields) == nil && len(fields) > 0 {
				keys := make([]string, 0, len(fields))
				for k := range fields {
					if safeArg.MatchString(k) {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				if all, err := r.Run(ctx, o, append(base, "--fields", strings.Join(keys, ","))...); err == nil {
					if more := parseRows(all); len(more) > 0 {
						rows = more
					}
				}
			}
		}
	}
	setRows(src, rows)
	if src.Status == "not_found" {
		src.Detail = "Logpull has no record for this Ray ID (retention is about 7 days)."
	}
	return src
}

// explorerDatasets reports which Log Explorer datasets are enabled for a zone.
// The listing's shape isn't documented, so any object naming a dataset counts
// unless it says enabled:false.
func (r *Runner) explorerDatasets(ctx context.Context, o Options, zoneID string) (map[string]bool, error) {
	b, err := r.Run(ctx, o, "logs", "datasets", "list", "--zone", zoneID)
	if err != nil {
		return nil, err
	}
	return enabledDatasets(b)
}

func enabledDatasets(b []byte) (map[string]bool, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("cf logs datasets list: unexpected output: %s", clip(string(b), 200))
	}
	out := map[string]bool{}
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			on := true
			if en, ok := t["enabled"].(bool); ok {
				on = en
			}
			for _, val := range t {
				if s, ok := val.(string); ok {
					if s == "http_requests" || s == "firewall_events" {
						out[s] = out[s] || on
					}
					continue // a string here belongs to this object; don't count it again as enabled
				}
				walk(val)
			}
		case string:
			if t == "http_requests" || t == "firewall_events" {
				out[t] = true
			}
		}
	}
	walk(v)
	return out, nil
}

// analyticsQuery runs a templated query against the Analytics SQL API.
func (r *Runner) analyticsQuery(ctx context.Context, o Options, sql string, flags ...string) ([]byte, error) {
	if !argSQL.MatchString(sql) {
		return nil, errors.New("refusing analytics SQL with unexpected characters")
	}
	for _, f := range flags {
		if !safeArg.MatchString(f) {
			return nil, fmt.Errorf("refusing unsafe cf argument %q", f)
		}
	}
	// Flags first so the SQL (the positional) stays out of error messages.
	args := append(append([]string{"sql", "query"}, flags...), sql)
	return r.verifiedQuery(ctx, o, args, analyticsAPI)
}

// explorerQuery runs a templated Log Explorer query. The API takes the SQL as
// the raw request body, which cf reads from a file in the working directory.
func (r *Runner) explorerQuery(ctx context.Context, o Options, zoneID, sql string) ([]byte, error) {
	if !fileSQL.MatchString(sql) {
		return nil, errors.New("refusing Log Explorer SQL with unexpected characters")
	}
	if !hexID.MatchString(zoneID) {
		return nil, fmt.Errorf("invalid zone id %q", zoneID)
	}
	if o.Dir == "" {
		return nil, errors.New("Log Explorer queries need a working directory")
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(o.Dir, "rayquery-*.sql")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, werr := f.WriteString(sql)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, werr
	}
	return r.verifiedQuery(ctx, o, []string{"logs", "query", "--zone", zoneID, "--file", filepath.Base(f.Name())}, explorerAPI)
}

// resolveZone maps a zone id, zone name or hostname to the zone, using known
// zones first and the cf CLI otherwise.
func (r *Runner) resolveZone(ctx context.Context, o Options, zone string, known []RayZone) (*RayZone, error) {
	zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if u := strings.Index(zone, "://"); u >= 0 { // pasted URL
		zone = zone[u+3:]
	}
	zone, _, _ = strings.Cut(zone, "/")
	with := func(z RayZone) *RayZone {
		if z.AccountID == "" {
			z.AccountID = o.AccountID
		}
		return &z
	}
	// Most specific known zone wins (sub.example.com over example.com).
	var best *RayZone
	for i := range known {
		z := known[i]
		n := strings.ToLower(z.Name)
		if strings.EqualFold(z.ID, zone) || n == zone || (n != "" && strings.HasSuffix(zone, "."+n) && (best == nil || len(n) > len(best.Name))) {
			best = &z
			if strings.EqualFold(z.ID, zone) || n == zone {
				break
			}
		}
	}
	if best != nil {
		return with(*best), nil
	}
	if hexID.MatchString(zone) {
		var z apiZone
		if err := r.getJSON(ctx, o, &z, "zones", "get", "--zone", zone); err != nil {
			return nil, err
		}
		return with(RayZone{ID: z.ID, Name: z.Name, Plan: z.Plan.Name, AccountID: z.Account.ID}), nil
	}
	if zone == "" || !safeArg.MatchString(zone) {
		return nil, fmt.Errorf("invalid zone %q", zone)
	}
	// A hostname: try it, then its parents, as the zone name.
	labels := strings.Split(zone, ".")
	var firstErr error
	for i := 0; i+2 <= len(labels) && i < 4; i++ {
		name := strings.Join(labels[i:], ".")
		args := []string{"zones", "list", "--name", name}
		if o.AccountID != "" {
			args = append(args, "--account-id", o.AccountID)
		}
		var zs []apiZone
		if err := r.getJSON(ctx, o, &zs, args...); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, z := range zs {
			if strings.EqualFold(z.Name, name) {
				return with(RayZone{ID: z.ID, Name: z.Name, Plan: z.Plan.Name, AccountID: z.Account.ID}), nil
			}
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, fmt.Errorf("zone %s not found for this profile/account", zone)
}

type rulesetMeta struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Phase string `json:"phase"`
	Name  string `json:"name"`
}

type apiRule struct {
	ID          string         `json:"id"`
	Ref         string         `json:"ref"`
	Action      string         `json:"action"`
	Description string         `json:"description"`
	Expression  string         `json:"expression"`
	Enabled     *bool          `json:"enabled"`
	Categories  []string       `json:"categories"`
	Ratelimit   map[string]any `json:"ratelimit"`
}

type apiRuleset struct {
	rulesetMeta
	Rules []apiRule `json:"rules"`
}

func (r *Runner) listRulesets(ctx context.Context, o Options, zoneID string) ([]rulesetMeta, error) {
	var out []rulesetMeta
	err := r.getJSON(ctx, o, &out, "rulesets", "list", "--zone", zoneID, "--per-page", "50")
	return out, err
}

// Phases whose rules decide whether a request is blocked or challenged.
var candidatePhases = map[string]bool{"http_request_firewall_custom": true, "http_ratelimit": true, "http_request_sbfm": true}

// rayRules reads the definitions of rules the logs name, and — when the
// request was blocked or challenged but no log names the rule — the zone's own
// custom, rate limiting and bot rules with the same action, as candidates.
func (r *Runner) rayRules(ctx context.Context, o Options, zoneID string, req *RayRequest, events []RayEvent, rulesets []rulesetMeta) (matched, candidates []RayRule) {
	want := map[string]bool{}
	var wantOrder []string
	preferRS := map[string]bool{}
	addWant := func(id string) {
		for _, x := range strings.FieldsFunc(id, func(c rune) bool { return c == ',' || c == ' ' }) {
			if hexID.MatchString(x) && !want[x] {
				want[x] = true
				wantOrder = append(wantOrder, x)
			}
		}
	}
	if req != nil {
		addWant(req.RuleID)
	}
	for _, e := range events {
		addWant(e.RuleID)
		if hexID.MatchString(e.RulesetID) {
			preferRS[e.RulesetID] = true
		}
	}
	act := terminatingAction(req, events)
	needCandidates := len(want) == 0 && (actionFamily(act) != "" || (req != nil && req.EdgeStatus == 429))
	if len(want) == 0 && !needCandidates {
		return nil, nil
	}

	// Read order: rulesets the events name, then the zone's own, then managed.
	rank := func(m rulesetMeta) int {
		switch {
		case preferRS[m.ID]:
			return 0
		case m.Kind == "zone" && candidatePhases[m.Phase]:
			return 1
		case m.Kind == "zone":
			return 2
		case m.Kind == "managed":
			return 3
		}
		return 4
	}
	order := append([]rulesetMeta{}, rulesets...)
	for id := range preferRS {
		if !containsRS(order, id) {
			order = append(order, rulesetMeta{ID: id})
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return rank(order[i]) < rank(order[j]) })

	found := map[string]RayRule{}
	reads := 0
	for _, m := range order {
		isCand := needCandidates && m.Kind == "zone" && candidatePhases[m.Phase]
		if !isCand && len(found) == len(want) {
			continue
		}
		if reads >= maxRulesetReads || ctx.Err() != nil {
			break
		}
		reads++
		var rs apiRuleset
		if err := r.getJSON(ctx, o, &rs, "rulesets", "get", m.ID, "--zone", zoneID); err != nil {
			continue
		}
		if rs.ID == "" {
			rs.rulesetMeta = m
		}
		for _, ru := range rs.Rules {
			rr := toRayRule(rs, ru)
			if want[ru.ID] {
				rr.Matched = true
				rr.Mentions = mentions(ru.Expression, req)
				found[ru.ID] = rr
			} else if needCandidates && rs.Kind == "zone" && candidatePhases[rs.Phase] && (ru.Enabled == nil || *ru.Enabled) && ruleMatchesAction(rs.Phase, ru.Action, act, req) {
				rr.Mentions = mentions(ru.Expression, req)
				candidates = append(candidates, rr)
			}
		}
	}
	for _, id := range wantOrder {
		if rr, ok := found[id]; ok {
			matched = append(matched, rr)
		} else {
			matched = append(matched, RayRule{ID: id, Matched: true, Description: "(definition not found in the zone's rulesets)"})
		}
	}
	// Candidates mentioning this request first; for a 429, rate limiting rules
	// before other block rules (those answer 403 unless customised).
	limited := req != nil && req.EdgeStatus == 429
	score := func(c RayRule) int {
		s := 2 * len(c.Mentions)
		if limited && c.Phase == "http_ratelimit" {
			s++
		}
		return s
	}
	sort.SliceStable(candidates, func(i, j int) bool { return score(candidates[i]) > score(candidates[j]) })
	return matched, candidates
}

func containsRS(xs []rulesetMeta, id string) bool {
	for _, x := range xs {
		if x.ID == id {
			return true
		}
	}
	return false
}

// failSource records an error, telling "not available on this plan/token"
// apart from other failures.
func failSource(src *RaySource, err error, hint string) {
	msg := err.Error()
	l := strings.ToLower(msg)
	src.Status = "error"
	for _, k := range []string{"403", "forbidden", "entitlement", "not entitled", "not permitted", "unauthorized", "not authorized", "not allowed"} {
		if strings.Contains(l, k) {
			src.Status = "unavailable"
			src.Hint = hint
			break
		}
	}
	src.Detail = msg
}

func setRows(src *RaySource, rows []map[string]any) {
	src.Rows = rows
	if len(rows) > 0 {
		src.Status = "found"
	} else {
		src.Status = "not_found"
	}
}

// parseRows accepts a JSON array of objects, an object (possibly wrapping
// result/data/rows), or newline-delimited JSON objects.
func parseRows(b []byte) []map[string]any {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	var arr []map[string]any
	if json.Unmarshal(b, &arr) == nil {
		return nonEmpty(arr)
	}
	var one map[string]any
	if json.Unmarshal(b, &one) == nil {
		for _, k := range []string{"result", "data", "rows"} {
			switch inner := one[k].(type) {
			case []any:
				var out []map[string]any
				for _, x := range inner {
					if m, ok := x.(map[string]any); ok {
						out = append(out, m)
					}
				}
				return nonEmpty(out)
			case map[string]any:
				return nonEmpty([]map[string]any{inner})
			}
		}
		// An API envelope without rows ({"success":…, "errors":…}) is not a record.
		if _, env := one["success"]; env {
			return nil
		}
		return nonEmpty([]map[string]any{one})
	}
	var out []map[string]any
	for _, line := range bytes.Split(b, []byte("\n")) {
		var m map[string]any
		if json.Unmarshal(bytes.TrimSpace(line), &m) == nil {
			out = append(out, m)
		}
	}
	return nonEmpty(out)
}

func nonEmpty(rows []map[string]any) []map[string]any {
	var out []map[string]any
	for _, r := range rows {
		if len(r) > 0 {
			out = append(out, r)
		}
	}
	return out
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func onOff(v any) string {
	if b, ok := v.(bool); ok {
		if b {
			return "on"
		}
		return "off"
	}
	return settingString(v)
}

// group runs functions concurrently with a concurrency limit.
type group struct {
	wg  sync.WaitGroup
	sem chan struct{}
}

func newGroup(n int) *group { return &group{sem: make(chan struct{}, n)} }

func (g *group) run(f func()) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		g.sem <- struct{}{}
		defer func() { <-g.sem }()
		f()
	}()
}

func (g *group) wait() { g.wg.Wait() }
