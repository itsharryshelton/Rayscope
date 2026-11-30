package cfcli

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Account audit logs: "what changed before it broke". Both audit log APIs are
// plain GETs read through getJSON: Audit Logs v2
// (`cf accounts logs audit list`, GET /accounts/{id}/logs/audit) first, then
// the legacy v1 API (`cf audit-logs list`, GET /accounts/{id}/audit_logs)
// when v2 fails. cf prints only the result array, so there is no cursor
// paging; one page of up to maxChanges entries is read, newest first.

// ChangesSpec says which audit log entries to read.
type ChangesSpec struct {
	Options            // AccountID is required
	ZoneID   string    // filter to this zone (v2); optional
	ZoneName string    // zone name (v1 filter, and v2 when there is no id); optional
	Since    time.Time // zero = Until - 24h
	Until    time.Time // zero = now
	Limit    int       // default 200, max maxChanges
	Now      time.Time // zero = time.Now(); for tests
}

// ChangesResult is the account's audit log for a window.
type ChangesResult struct {
	AccountID  string       `json:"accountId,omitempty"`
	Zone       string       `json:"zone,omitempty"`
	ZoneID     string       `json:"zoneId,omitempty"`
	Since      time.Time    `json:"since"`
	Until      time.Time    `json:"until"`
	Around     string       `json:"around,omitempty"` // the request time the window is centred on (Ray lookups)
	API        string       `json:"api,omitempty"`    // v2 | v1: which audit log API answered
	Entries    []AuditEntry `json:"entries"`
	Truncated  bool         `json:"truncated,omitempty"` // more entries exist in the window than were read
	Source     *RaySource   `json:"source,omitempty"`
	StartedAt  time.Time    `json:"startedAt"`
	DurationMs float64      `json:"durationMs"`
	Error      string       `json:"error,omitempty"`
}

// AuditEntry is one change from the account audit log.
type AuditEntry struct {
	ID           string `json:"id,omitempty"`
	Time         string `json:"time"`
	ActorEmail   string `json:"actorEmail,omitempty"`
	ActorType    string `json:"actorType,omitempty"`    // user | account | cloudflare_admin | system
	ActorContext string `json:"actorContext,omitempty"` // dash | api_token | api_key | oauth … (v2)
	ActorIP      string `json:"actorIp,omitempty"`
	TokenName    string `json:"tokenName,omitempty"`
	Interface    string `json:"interface,omitempty"` // UI | API (v1)
	Action       string `json:"action"`
	Result       string `json:"result,omitempty"` // success | failure
	Description  string `json:"description,omitempty"`
	Product      string `json:"product,omitempty"`
	ResourceType string `json:"resourceType,omitempty"`
	ResourceID   string `json:"resourceId,omitempty"`
	Zone         string `json:"zone,omitempty"`
	ZoneID       string `json:"zoneId,omitempty"`
	Method       string `json:"method,omitempty"`
	URI          string `json:"uri,omitempty"`
	Change       string `json:"change,omitempty"` // old → new summary (secrets redacted)
	Area         string `json:"area,omitempty"`   // security | dns | tls | workers | cache | rules | access | other
	Security     bool   `json:"security,omitempty"`
}

const (
	defaultChanges = 200
	maxChanges     = 500
	auditHint      = "Audit logs are account-level: the cf profile's token needs Account Settings Read on the customer's account (for a cf OAuth login, the auditlogs:read scope), and Rayscope needs the account id (set it on the customer, or pull the account first)."
)

// AuditChanges reads the account audit log for a window, optionally filtered
// to one zone. It reports through a RaySource so a Ray lookup can list it
// beside its other sources.
func (r *Runner) AuditChanges(ctx context.Context, spec ChangesSpec) *ChangesResult {
	t0 := time.Now()
	src := &RaySource{Key: "auditLogs", Name: "Audit logs · account changes", Command: "cf accounts logs audit list"}
	res := &ChangesResult{AccountID: spec.AccountID, Zone: spec.ZoneName, ZoneID: spec.ZoneID, Source: src, StartedAt: t0, Entries: []AuditEntry{}}
	defer func() { res.DurationMs = float64(time.Since(t0).Microseconds()) / 1000 }()
	now := spec.Now
	if now.IsZero() {
		now = time.Now()
	}
	res.Until = spec.Until
	if res.Until.IsZero() || res.Until.After(now) {
		res.Until = now
	}
	res.Until = res.Until.UTC().Truncate(time.Second)
	res.Since = spec.Since.UTC().Truncate(time.Second)
	if spec.Since.IsZero() || !res.Since.Before(res.Until) {
		res.Since = res.Until.Add(-24 * time.Hour)
	}
	fail := func(status, msg string) *ChangesResult {
		src.Status, src.Detail, src.Hint = status, msg, auditHint
		res.Error = msg
		return res
	}
	switch {
	case spec.AccountID == "":
		return fail("skipped", "no account id known for this customer, so the account audit log can't be read")
	case !hexID.MatchString(spec.AccountID):
		return fail("error", fmt.Sprintf("invalid account id %q", spec.AccountID))
	case spec.ZoneID != "" && !hexID.MatchString(spec.ZoneID):
		return fail("error", fmt.Sprintf("invalid zone id %q", spec.ZoneID))
	case spec.ZoneName != "" && !safeArg.MatchString(spec.ZoneName):
		return fail("error", fmt.Sprintf("invalid zone name %q", spec.ZoneName))
	}
	limit := spec.Limit
	if limit <= 0 {
		limit = defaultChanges
	}
	limit = min(limit, maxChanges)
	window := []string{"--since", ts(res.Since), "--before", ts(res.Until), "--direction", "desc"}
	fetch := strconv.Itoa(limit + 1) // one extra to tell whether the window holds more

	v2 := append([]string{"accounts", "logs", "audit", "list"}, window...)
	v2 = append(v2, "--limit", fetch)
	switch {
	case spec.ZoneID != "":
		v2 = append(v2, "--zone-id", spec.ZoneID)
	case spec.ZoneName != "":
		v2 = append(v2, "--zone-name", spec.ZoneName)
	}
	rows, err := r.auditRows(ctx, spec.Options, v2)
	if err == nil {
		res.API = "v2"
		for _, row := range rows {
			res.Entries = append(res.Entries, auditV2(row))
		}
	} else {
		v1 := append([]string{"audit-logs", "list"}, window...)
		v1 = append(v1, "--per-page", fetch)
		if spec.ZoneName != "" {
			v1 = append(v1, "--zone-name", spec.ZoneName)
		}
		rows1, err1 := r.auditRows(ctx, spec.Options, v1)
		if err1 != nil {
			failSource(src, fmt.Errorf("%v; legacy audit log API: %v", err, err1), auditHint)
			res.Error = src.Detail
			return res
		}
		res.API = "v1"
		src.Command = "cf audit-logs list"
		for _, row := range rows1 {
			e := auditV1(row)
			// v1 can only filter by zone name; drop entries for other zones.
			if spec.ZoneName == "" && spec.ZoneID != "" && e.ZoneID != "" && e.ZoneID != spec.ZoneID {
				continue
			}
			res.Entries = append(res.Entries, e)
		}
		src.Detail = "Audit Logs v2 failed (" + clip(err.Error(), 200) + "); read the legacy v1 audit log instead. "
	}
	sort.SliceStable(res.Entries, func(i, j int) bool { return res.Entries[i].Time > res.Entries[j].Time })
	if len(res.Entries) > limit {
		res.Entries, res.Truncated = res.Entries[:limit], true
	}
	where := ""
	if z := firstNonEmptyStr(spec.ZoneName, spec.ZoneID); z != "" {
		where = " for zone " + z
	}
	span := fmt.Sprintf("between %s and %s%s", ts(res.Since), ts(res.Until), where)
	if len(res.Entries) == 0 {
		src.Status = "not_found"
		src.Detail += "No changes recorded " + span + "."
		return res
	}
	sec := 0
	for _, e := range res.Entries {
		if e.Security {
			sec++
		}
	}
	src.Status = "found"
	src.Detail += fmt.Sprintf("%d change(s) %s", len(res.Entries), span)
	if sec > 0 {
		src.Detail += fmt.Sprintf(", %d to security configuration", sec)
	}
	src.Detail += "."
	if res.Truncated {
		src.Detail += fmt.Sprintf(" Only the newest %d are shown.", limit)
	}
	return res
}

// auditRows runs an audit log list (a GET) and returns its records.
func (r *Runner) auditRows(ctx context.Context, o Options, args []string) ([]map[string]any, error) {
	b, err := r.Run(ctx, o, args...)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("cf %s: unexpected output: %s", commandWords(args), clip(string(b), 200))
	}
	return parseRows(b), nil
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func auditTime(v any) string {
	if t, ok := parseTime(str(v)); ok {
		return t.Format(time.RFC3339)
	}
	return str(v)
}

// auditV2 reads an Audit Logs v2 record.
func auditV2(m map[string]any) AuditEntry {
	act, actor, res, zone, raw := obj(m["action"]), obj(m["actor"]), obj(m["resource"]), obj(m["zone"]), obj(m["raw"])
	e := AuditEntry{
		ID: str(m["id"]), Time: auditTime(act["time"]), Action: str(act["type"]), Result: str(act["result"]), Description: str(act["description"]),
		ActorEmail: str(actor["email"]), ActorType: str(actor["type"]), ActorContext: str(actor["context"]), ActorIP: str(actor["ip_address"]), TokenName: str(actor["token_name"]),
		Product: str(res["product"]), ResourceType: str(res["type"]), ResourceID: str(res["id"]),
		Zone: str(zone["name"]), ZoneID: str(zone["id"]), Method: str(raw["method"]), URI: str(raw["uri"]),
	}
	// v2 records the request that made the change (the new value), not the old one.
	if req := res["request"]; !emptyJSON(req) {
		e.Change = changeSummary(nil, req)
	}
	e.Area, e.Security = auditArea(e)
	return e
}

// auditV1 reads a legacy audit log record.
func auditV1(m map[string]any) AuditEntry {
	act, actor, res, meta := obj(m["action"]), obj(m["actor"]), obj(m["resource"]), obj(m["metadata"])
	e := AuditEntry{
		ID: str(m["id"]), Time: auditTime(m["when"]), Action: str(act["type"]), Interface: str(m["interface"]),
		ActorEmail: str(actor["email"]), ActorType: str(actor["type"]), ActorIP: str(actor["ip"]),
		ResourceType: str(res["type"]), ResourceID: str(res["id"]),
		Zone: firstNonEmptyStr(str(meta["zone_name"]), str(meta["zoneName"])), ZoneID: firstNonEmptyStr(str(meta["zone_id"]), str(meta["zoneId"])),
	}
	if ok, isBool := act["result"].(bool); isBool {
		e.Result = map[bool]string{true: "success", false: "failure"}[ok]
	}
	var parts []string
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "zone") || secretKey.MatchString(lk) || len(parts) >= 3 {
			continue
		}
		if s := str(meta[k]); s != "" && !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
			parts = append(parts, k+" "+clip(s, 60))
		}
	}
	e.Description = strings.Join(parts, " · ")
	oldV, newV := firstValue(m["oldValueJson"], m["oldValue"]), firstValue(m["newValueJson"], m["newValue"])
	if oldV != nil || newV != nil {
		e.Change = changeSummary(oldV, newV)
	}
	e.Area, e.Security = auditArea(e)
	return e
}

// firstValue returns the first non-empty value, decoding JSON held in a string.
func firstValue(vs ...any) any {
	for _, v := range vs {
		if emptyJSON(v) {
			continue
		}
		if s, ok := v.(string); ok {
			var dec any
			if t := strings.TrimSpace(s); (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Unmarshal([]byte(t), &dec) == nil {
				return dec
			}
		}
		return v
	}
	return nil
}

func emptyJSON(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case map[string]any:
		return len(x) == 0
	case []any:
		return len(x) == 0
	}
	return false
}

// secretKey matches field names whose values must not be shown.
var secretKey = regexp.MustCompile(`(?i)(secret|token|password|passwd|private|api_?key|credential|signing|psk|auth)`)

// changeSummary describes what changed: "key: old → new" per changed field
// (at most four), "set …" when only the new value is known, "removed …" when
// only the old one is. Values under secret-looking keys are redacted.
func changeSummary(oldV, newV any) string {
	oldV, newV = redact(oldV), redact(newV)
	om, oOK := oldV.(map[string]any)
	nm, nOK := newV.(map[string]any)
	const maxKeys = 4
	switch {
	case oOK && nOK:
		var parts []string
		changed := 0
		for _, k := range unionKeys(om, nm) {
			a, b := compact(om[k]), compact(nm[k])
			if a == b {
				continue
			}
			changed++
			if len(parts) < maxKeys {
				parts = append(parts, fmt.Sprintf("%s: %s → %s", k, orNone(a), orNone(b)))
			}
		}
		if changed > maxKeys {
			parts = append(parts, fmt.Sprintf("+%d more", changed-maxKeys))
		}
		if len(parts) == 0 {
			return "no field changed"
		}
		return strings.Join(parts, "; ")
	case nOK && emptyJSON(oldV):
		return "set " + fields(nm, maxKeys)
	case oOK && emptyJSON(newV):
		return "removed " + fields(om, maxKeys)
	case emptyJSON(oldV):
		return "set " + compact(newV)
	case emptyJSON(newV):
		return "removed " + compact(oldV)
	}
	return compact(oldV) + " → " + compact(newV)
}

func fields(m map[string]any, n int) string {
	var parts []string
	keys := unionKeys(m, nil)
	for _, k := range keys {
		if len(parts) == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(keys)-n))
			break
		}
		parts = append(parts, k+"="+orNone(compact(m[k])))
	}
	return strings.Join(parts, ", ")
}

func unionKeys(a, b map[string]any) []string {
	seen := map[string]bool{}
	var keys []string
	for _, m := range []map[string]any{a, b} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

func orNone(s string) string {
	if s == "" {
		return "∅"
	}
	return s
}

// compact renders a value on one line, clipped.
func compact(v any) string {
	if s, ok := v.(string); ok {
		return clip(strings.Join(strings.Fields(s), " "), 80)
	}
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return clip(string(b), 80)
}

// redact replaces values under secret-looking keys, recursively.
func redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if secretKey.MatchString(k) && !emptyJSON(val) {
				out[k] = "<redacted>"
			} else {
				out[k] = redact(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redact(val)
		}
		return out
	}
	return v
}

// auditAreas classifies a change by keywords in its product, resource type,
// action and URI. Security areas are the ones that can block, challenge or
// rate-limit a request.
var auditAreas = []struct {
	area     string
	security bool
	words    []string
}{
	{"security", true, []string{"waf", "firewall", "ruleset", "rate_limit", "ratelimit", "rate-limit", "rate limit", "bot", "security", "access_rule", "access rule", "lockdown", "ua_rule", "user_agent", "user-agent", "challenge", "ddos", "managed_rule", "api_shield", "api shield", "turnstile", "rules/lists", "rules_list", "ip_list", "list_item", "page_shield"}},
	{"access", false, []string{"access", "zero_trust", "zero trust", "gateway"}},
	{"dns", false, []string{"dns"}},
	{"tls", false, []string{"ssl", "tls", "certificate", "cert_pack", "origin_ca"}},
	{"workers", false, []string{"worker", "script", "snippet", "route", "pages"}},
	{"cache", false, []string{"cache", "purge", "argo", "tiered"}},
	{"rules", false, []string{"page_rule", "pagerule", "page rule", "redirect", "transform", "origin_rule", "config_rule", "rules", "setting"}},
}

func auditArea(e AuditEntry) (string, bool) {
	hay := strings.ToLower(strings.Join([]string{e.Product, e.ResourceType, e.Action, e.URI, e.Description}, " "))
	for _, a := range auditAreas {
		for _, w := range a.words {
			if strings.Contains(hay, w) {
				return a.area, a.security
			}
		}
	}
	return "other", false
}

// AddRayChanges adds the audit-log source to a finished lookup that ran with
// NoChanges set (the service does this while waiting for analytics to catch
// up, so the audit log is read once, for the final result, not per retry).
// Lookups that failed before a verdict are left alone, as RayLookup does.
func (r *Runner) AddRayChanges(ctx context.Context, spec RaySpec, res *RayResult) {
	if res == nil || res.Error != "" {
		return
	}
	spec.NoChanges = false
	now := spec.Now
	if now.IsZero() {
		now = time.Now()
	}
	r.rayChanges(ctx, spec.Options, spec, now, res)
}

// rayChanges adds the account audit log around the request time to a Ray
// lookup: by default 24 hours before to 1 hour after it, or the 24 hours
// ending now when the request time is unknown. It runs after the verdict is
// made, so the audit source never counts as a place the Ray ID was searched.
func (r *Runner) rayChanges(ctx context.Context, o Options, spec RaySpec, now time.Time, res *RayResult) {
	if spec.NoChanges || ctx.Err() != nil {
		return
	}
	before, after := spec.ChangesBefore, spec.ChangesAfter
	if before <= 0 {
		before = 24 * time.Hour
	}
	before = min(before, time.Duration(maxRayHours)*time.Hour)
	if after <= 0 {
		after = time.Hour
	}
	center, around := now, ""
	if q := res.Request; q != nil {
		if t, ok := parseTime(q.Time); ok {
			center, around = t, q.Time
		}
	}
	co := o
	co.AccountID = firstNonEmptyStr(res.Zone.AccountID, o.AccountID)
	cr := r.AuditChanges(ctx, ChangesSpec{Options: co, ZoneID: res.Zone.ID, ZoneName: res.Zone.Name,
		Since: center.Add(-before), Until: center.Add(after), Limit: 100, Now: now})
	cr.Around = around
	res.Sources = append(res.Sources, cr.Source)
	cr.Source = nil // listed in res.Sources
	res.Changes = cr
	if sec := securityChanges(cr.Entries); len(sec) > 0 && around != "" {
		res.Notes = append(res.Notes, fmt.Sprintf("%d security configuration change(s) in the audit log around this request — see Recent changes; the newest: %s.", len(sec), describeChange(sec[0])))
	}
}

func securityChanges(es []AuditEntry) []AuditEntry {
	var out []AuditEntry
	for _, e := range es {
		if e.Security {
			out = append(out, e)
		}
	}
	return out
}

// describeChange is a one-line description of a change for notes and summaries.
func describeChange(e AuditEntry) string {
	what := firstNonEmptyStr(e.Description, strings.TrimSpace(e.Action+" "+firstNonEmptyStr(e.ResourceType, e.Product)))
	who := firstNonEmptyStr(e.ActorEmail, e.TokenName, e.ActorType)
	s := what
	if who != "" {
		s += " by " + who
	}
	if e.Time != "" {
		s += " at " + e.Time
	}
	return s
}
