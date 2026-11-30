package cfcli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeAccount = "abcdefabcdefabcdefabcdefabcdef01"

// fakeIncidentCF answers the audit log and request tracer commands.
// RAYSCOPE_FAKE_INCIDENT picks the behaviour:
//
//	""             audit logs v2 work; the tracer behaves
//	audit-v1       v2 is not found, the legacy v1 API works
//	audit-denied   both audit log APIs answer 403
//	trace-get      the tracer's dry-run shows a GET
//	trace-url      … a POST to another endpoint
//	trace-account  … a POST for another account
//	trace-body     … a different body (skip_response false)
//	trace-nodry    … no dry-run JSON at all
//	trace-denied   the real trace call answers 403
//
// Every call is appended to RAYSCOPE_FAKE_LOG, when set.
func fakeIncidentCF(args []string, words string) (int, bool) {
	mode := os.Getenv("RAYSCOPE_FAKE_INCIDENT")
	if lf := os.Getenv("RAYSCOPE_FAKE_LOG"); lf != "" {
		if f, err := os.OpenFile(lf, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintln(f, strings.Join(args, " "))
			f.Close()
		}
	}
	flag := func(name string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	dry := false
	for _, a := range args {
		dry = dry || a == "--dry-run"
	}
	apiErr := func(msg string) (int, bool) {
		fmt.Fprint(os.Stderr, "\n┌ APIError\n│ "+msg+"\n└\n")
		return 1, true
	}
	acct := os.Getenv("CLOUDFLARE_ACCOUNT_ID")
	switch words {
	case "accounts logs audit list":
		switch mode {
		case "audit-v1":
			return apiErr("[10000] not found\n│ 404 Not Found · HTTP /accounts/x/logs/audit")
		case "audit-denied":
			return apiErr("[10000] Authentication error\n│ 403 Forbidden · HTTP /accounts/x/logs/audit")
		}
		if acct != fakeAccount || flag("--since") == "" || flag("--before") == "" || flag("--direction") != "desc" || flag("--limit") == "" {
			return apiErr(fmt.Sprintf("bad audit call %q (account %s)", args, acct))
		}
		if z := flag("--zone-id"); z != "" && z != fakeZoneID {
			return apiErr("unexpected zone " + z)
		}
		fmt.Printf(`[
{"id":"a1","account":{"id":%[1]q},"action":{"time":"2026-11-04T10:02:00Z","type":"update","result":"success","description":"Update ruleset rule"},
 "actor":{"email":"dev@example.com","type":"user","context":"dash","ip_address":"198.51.100.7"},
 "resource":{"product":"rulesets","type":"ruleset.rule","id":%[2]q,"request":{"action":"block","expression":"(http.request.uri.path contains \"/wp-login.php\")","enabled":true}},
 "zone":{"id":%[3]q,"name":"example.com"},"raw":{"method":"PATCH","uri":"/zones/x/rulesets/y/rules/z","cf_ray_id":"8f1a2b3c4d5e6f70"}},
{"id":"a2","action":{"time":"2026-11-04T09:30:00Z","type":"create","result":"success"},
 "actor":{"type":"account","context":"api_token","token_name":"ci-deploy","token_id":"t1"},
 "resource":{"product":"dns","type":"dns.record","id":"r1","request":{"type":"A","name":"api.example.com","content":"203.0.113.20","api_key":"hunter2"}},
 "zone":{"id":%[3]q,"name":"example.com"}},
{"id":"a3","action":{"time":"2026-11-04T11:00:00Z","type":"login","result":"success"},"actor":{"email":"ops@example.com","type":"user"},"resource":{"product":"user","type":"login"}}
]`, fakeAccount, fakeRuleWP, fakeZoneID)
	case "audit-logs list":
		if mode == "audit-denied" {
			return apiErr("[10000] Authentication error\n│ 403 Forbidden · HTTP /accounts/x/audit_logs")
		}
		if acct != fakeAccount || flag("--per-page") == "" || flag("--since") == "" {
			return apiErr(fmt.Sprintf("bad v1 audit call %q", args))
		}
		fmt.Print(`[
{"id":"v1a","when":"2026-11-04T10:00:00Z","action":{"type":"rule_update","result":true},"actor":{"email":"dev@example.com","type":"user","ip":"198.51.100.7"},
 "interface":"UI","metadata":{"zone_name":"example.com","zone_id":"` + fakeZoneID + `","description":"Block WordPress login"},
 "oldValueJson":{"enabled":false,"secret":"s3cr3t"},"newValueJson":{"enabled":true,"secret":"n3w"},"resource":{"type":"firewall_rule","id":"x"}},
{"id":"v1b","when":"2026-11-04T09:00:00Z","action":{"type":"rec_add","result":false},"actor":{"email":"ops@example.com","type":"user"},
 "metadata":{"zone_name":"other.example","zone_id":"99999999999999999999999999999999","name":"x"},"newValue":"{\"content\":\"1.2.3.4\"}","resource":{"type":"DNS_record"}}
]`)
	case "request-tracers traces create":
		var bodyArg string
		for _, a := range args {
			if strings.HasPrefix(a, "--body=@") {
				bodyArg = strings.TrimPrefix(a, "--body=@")
			}
		}
		raw, err := os.ReadFile(bodyArg) // relative to the per-customer dir
		if err != nil {
			return apiErr("cannot read body: " + err.Error())
		}
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil {
			return apiErr("bad body json")
		}
		if dry {
			method, url := "POST", "https://api.cloudflare.com/client/v4/accounts/"+acct+"/request-tracer/trace"
			switch mode {
			case "trace-get":
				method = "GET"
			case "trace-url":
				url = "https://api.cloudflare.com/client/v4/accounts/" + acct + "/rulesets"
			case "trace-account":
				url = "https://api.cloudflare.com/client/v4/accounts/" + fakeZoneID + "/request-tracer/trace"
			case "trace-body":
				body["skip_response"] = false
			case "trace-nodry":
				fmt.Print("Created")
				return 0, true
			}
			out, _ := json.Marshal(map[string]any{"command": "cf request-tracers traces create", "method": method, "url": url, "bodyKind": "json", "body": body})
			fmt.Print(string(out))
			return 0, true
		}
		if mode == "trace-denied" {
			return apiErr("[10000] Authentication error\n│ 403 Forbidden · HTTP /accounts/x/request-tracer/trace")
		}
		matched := strings.Contains(fmt.Sprint(body["url"]), "/wp-login.php")
		fmt.Printf(`{"status_code":0,"trace":[
{"step_name":"http_request_firewall_custom","type":"phase","matched":%[1]t,"trace":[
  {"step_name":%[2]q,"type":"ruleset","name":"default","kind":"zone","matched":%[1]t,"trace":[
    {"step_name":%[3]q,"type":"rule","description":"Challenge admin","expression":"(http.request.uri.path contains \"/admin\")","action":"managed_challenge","matched":false},
    {"step_name":%[4]q,"type":"rule","description":"Block WordPress login","expression":"(http.request.uri.path contains \"/wp-login.php\")","action":"block","matched":%[1]t}]}]},
{"step_name":"http_request_cache_settings","type":"phase","matched":false}]}`, matched, fakeCustomRS, fakeRuleAdmin, fakeRuleWP)
	default:
		return 0, false
	}
	return 0, true
}

func incidentRunner(t *testing.T, mode string) (*Runner, string) {
	t.Helper()
	r := fakeRunner(t, "1.0")
	t.Setenv("RAYSCOPE_FAKE_INCIDENT", mode)
	log := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("RAYSCOPE_FAKE_LOG", log)
	return r, log
}

func calls(t *testing.T, log string) []string {
	t.Helper()
	b, _ := os.ReadFile(log)
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

var window = ChangesSpec{Since: fakeNow.Add(-24 * time.Hour), Until: fakeNow, Now: fakeNow}

func TestAuditChangesV2(t *testing.T) {
	r, _ := incidentRunner(t, "")
	spec := window
	spec.Options = Options{Profile: "acme", AccountID: fakeAccount, Dir: t.TempDir()}
	spec.ZoneID, spec.ZoneName = fakeZoneID, "example.com"
	res := r.AuditChanges(context.Background(), spec)
	if res.Error != "" || res.API != "v2" || res.Source.Status != "found" {
		t.Fatalf("api=%s source=%+v err=%s", res.API, res.Source, res.Error)
	}
	if len(res.Entries) != 3 || res.Entries[0].ID != "a3" || res.Entries[1].ID != "a1" {
		t.Fatalf("entries not newest first: %+v", res.Entries)
	}
	e := res.Entries[1]
	if !e.Security || e.Area != "security" || e.ActorEmail != "dev@example.com" || e.ActorContext != "dash" || e.Zone != "example.com" || e.Method != "PATCH" {
		t.Errorf("ruleset change = %+v", e)
	}
	if !strings.Contains(e.Change, "action=block") || !strings.Contains(e.Change, "enabled=true") {
		t.Errorf("change summary = %q", e.Change)
	}
	dns := res.Entries[2]
	if dns.Area != "dns" || dns.Security || dns.TokenName != "ci-deploy" || strings.Contains(dns.Change, "hunter2") || !strings.Contains(dns.Change, "api_key=<redacted>") {
		t.Errorf("dns change = %+v", dns)
	}
	if !strings.Contains(res.Source.Detail, "3 change(s)") || !strings.Contains(res.Source.Detail, "1 to security") {
		t.Errorf("detail = %q", res.Source.Detail)
	}
}

func TestAuditChangesFallsBackToV1(t *testing.T) {
	r, _ := incidentRunner(t, "audit-v1")
	spec := window
	spec.Options = Options{AccountID: fakeAccount, Dir: t.TempDir()}
	spec.ZoneID = fakeZoneID // no name: v1 can't filter, so other zones are dropped here
	res := r.AuditChanges(context.Background(), spec)
	if res.API != "v1" || res.Source.Command != "cf audit-logs list" || res.Source.Status != "found" {
		t.Fatalf("api=%s source=%+v", res.API, res.Source)
	}
	if len(res.Entries) != 1 {
		t.Fatalf("entries for other zones must be dropped: %+v", res.Entries)
	}
	e := res.Entries[0]
	if e.Change != "enabled: false → true; secret: <redacted> → <redacted>" && e.Change != "enabled: false → true" {
		t.Errorf("change = %q", e.Change)
	}
	if strings.Contains(e.Change, "s3cr3t") || e.Result != "success" || e.Interface != "UI" || !e.Security {
		t.Errorf("entry = %+v", e)
	}
	if !strings.Contains(res.Source.Detail, "Audit Logs v2 failed") {
		t.Errorf("detail should say v2 failed: %q", res.Source.Detail)
	}
}

func TestAuditChangesUnavailable(t *testing.T) {
	r, _ := incidentRunner(t, "audit-denied")
	spec := window
	spec.Options = Options{AccountID: fakeAccount, Dir: t.TempDir()}
	res := r.AuditChanges(context.Background(), spec)
	if res.Source.Status != "unavailable" || res.Source.Hint != auditHint || res.Error == "" {
		t.Errorf("source = %+v", res.Source)
	}
}

func TestAuditChangesRefusesBadInput(t *testing.T) {
	r := &Runner{Exe: "cf"} // never executed
	for name, spec := range map[string]ChangesSpec{
		"no account":  {},
		"bad account": {Options: Options{AccountID: "nope"}},
		"bad zone id": {Options: Options{AccountID: fakeAccount}, ZoneID: "x"},
		"bad zone":    {Options: Options{AccountID: fakeAccount}, ZoneName: "a b"},
	} {
		res := r.AuditChanges(context.Background(), spec)
		if res.Error == "" || (res.Source.Status != "skipped" && res.Source.Status != "error") {
			t.Errorf("%s: %+v", name, res.Source)
		}
	}
}

func TestAuditChangesTruncates(t *testing.T) {
	r, _ := incidentRunner(t, "")
	spec := window
	spec.Options = Options{AccountID: fakeAccount, Dir: t.TempDir()}
	spec.Limit = 2
	res := r.AuditChanges(context.Background(), spec)
	if !res.Truncated || len(res.Entries) != 2 || !strings.Contains(res.Source.Detail, "newest 2") {
		t.Errorf("truncated=%v entries=%d detail=%q", res.Truncated, len(res.Entries), res.Source.Detail)
	}
}

func TestRayLookupAddsRecentChanges(t *testing.T) {
	r := rayRunner(t, "free")
	t.Setenv("RAYSCOPE_FAKE_INCIDENT", "")
	spec := RaySpec{
		Options: Options{Profile: "acme", Dir: t.TempDir()},
		RayID:   fakeRay, Zone: "www.example.com", Now: fakeNow,
		Zones: []RayZone{{ID: fakeZoneID, Name: "example.com", AccountID: fakeAccount}},
	}
	res := r.RayLookup(context.Background(), spec)
	var audit *RaySource
	for _, s := range res.Sources {
		if s.Key == "auditLogs" {
			audit = s
		}
	}
	if audit == nil || audit.Status != "found" || res.Changes == nil || len(res.Changes.Entries) != 3 {
		t.Fatalf("audit source = %+v, changes = %+v", audit, res.Changes)
	}
	c := res.Changes
	if c.Around != "2026-11-04T11:17:20Z" || !c.Since.Equal(time.Date(2026, 11, 3, 11, 17, 20, 0, time.UTC)) || !c.Until.Equal(fakeNow) {
		t.Errorf("window = %s → %s around %s; want 24h before the request to now", c.Since, c.Until, c.Around)
	}
	if res.Verdict.Outcome != "blocked" {
		t.Errorf("verdict changed: %+v", res.Verdict)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "security configuration change") {
		t.Errorf("notes should mention the security change: %q", res.Notes)
	}

	spec.NoChanges = true
	res = r.RayLookup(context.Background(), spec)
	for _, s := range res.Sources {
		if s.Key == "auditLogs" {
			t.Error("NoChanges must skip the audit log")
		}
	}
}

func TestChangeSummary(t *testing.T) {
	for _, tc := range []struct {
		old, new any
		want     string
	}{
		{map[string]any{"a": 1.0, "b": "x"}, map[string]any{"a": 2.0, "b": "x"}, "a: 1 → 2"},
		{nil, map[string]any{"name": "www", "proxied": true}, "set name=www, proxied=true"},
		{map[string]any{"name": "www"}, nil, "removed name=www"},
		{"old", "new", "old → new"},
		{nil, "v", "set v"},
		{map[string]any{"token": "abc"}, map[string]any{"token": "def"}, "no field changed"},
		{map[string]any{"a": 1.0}, map[string]any{"a": 1.0}, "no field changed"},
		{nil, map[string]any{"k1": 1.0, "k2": 2.0, "k3": 3.0, "k4": 4.0, "k5": 5.0}, "set k1=1, k2=2, k3=3, k4=4, +1 more"},
	} {
		if got := changeSummary(tc.old, tc.new); got != tc.want {
			t.Errorf("changeSummary(%v, %v) = %q, want %q", tc.old, tc.new, got, tc.want)
		}
	}
}

func TestAuditArea(t *testing.T) {
	for _, tc := range []struct {
		e        AuditEntry
		area     string
		security bool
	}{
		{AuditEntry{Product: "rulesets"}, "security", true},
		{AuditEntry{ResourceType: "firewall_rule"}, "security", true},
		{AuditEntry{URI: "/zones/x/settings/security_level"}, "security", true},
		{AuditEntry{Product: "dns", ResourceType: "dns.record"}, "dns", false},
		{AuditEntry{ResourceType: "certificate_pack"}, "tls", false},
		{AuditEntry{Product: "workers", ResourceType: "script"}, "workers", false},
		{AuditEntry{Action: "purge_cache"}, "cache", false},
		{AuditEntry{Action: "login"}, "other", false},
	} {
		if a, s := auditArea(tc.e); a != tc.area || s != tc.security {
			t.Errorf("auditArea(%+v) = %s/%v, want %s/%v", tc.e, a, s, tc.area, tc.security)
		}
	}
}

// ---- request tracer ----

var traceZones = []string{"example.com", "shop.example.com"}

func TestTraceRequestValidation(t *testing.T) {
	ok := TraceRequest{URL: "HTTPS://WWW.Example.com/wp-login.php?x=1", Method: "post", Protocol: "2",
		Headers: []TraceHeader{{Name: "User-Agent", Value: "curl/8.0"}}, Country: "gb", BotScore: 5, SkipChallenge: true}
	b, zone, err := ok.build(traceZones)
	if err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	if zone != "example.com" || b.URL != "https://www.example.com/wp-login.php?x=1" || b.Method != "POST" || b.Protocol != "HTTP/2" || !b.SkipResponse ||
		b.Headers["user-agent"] != "curl/8.0" || b.Context == nil || b.Context.Geoloc.ISOCode != "GB" || b.Context.BotScore != 5 || !b.Context.SkipChallenge {
		t.Errorf("normalised body = %+v (zone %s)", b, zone)
	}
	if _, z, _ := (TraceRequest{URL: "https://a.shop.example.com/"}).build(traceZones); z != "shop.example.com" {
		t.Errorf("most specific zone should win, got %s", z)
	}
	min, _, err := TraceRequest{URL: "http://example.com"}.build(traceZones)
	if err != nil || min.Method != "GET" || min.Protocol != "HTTP/1.1" || min.Context != nil {
		t.Errorf("defaults = %+v, %v", min, err)
	}
	js, _ := json.Marshal(min)
	if !strings.Contains(string(js), `"skip_response":true`) {
		t.Errorf("body must always skip the origin: %s", js)
	}

	many := make([]TraceHeader, 17)
	for i := range many {
		many[i] = TraceHeader{Name: "accept", Value: "x"}
	}
	for name, tc := range map[string]struct {
		req   TraceRequest
		zones []string
	}{
		"empty url":          {TraceRequest{}, traceZones},
		"ftp":                {TraceRequest{URL: "ftp://example.com/"}, traceZones},
		"no scheme":          {TraceRequest{URL: "example.com/x"}, traceZones},
		"credentials":        {TraceRequest{URL: "https://u:p@example.com/"}, traceZones},
		"ip host":            {TraceRequest{URL: "https://203.0.113.9/"}, traceZones},
		"outside zones":      {TraceRequest{URL: "https://example.org/"}, traceZones},
		"suffix trick":       {TraceRequest{URL: "https://evilexample.com/"}, traceZones},
		"no zones known":     {TraceRequest{URL: "https://example.com/"}, nil},
		"odd port":           {TraceRequest{URL: "https://example.com:22/"}, traceZones},
		"fragment":           {TraceRequest{URL: "https://example.com/#x"}, traceZones},
		"space":              {TraceRequest{URL: "https://example.com/a b"}, traceZones},
		"non-ascii":          {TraceRequest{URL: "https://example.com/é"}, traceZones},
		"too long":           {TraceRequest{URL: "https://example.com/" + strings.Repeat("a", 2100)}, traceZones},
		"method TRACE":       {TraceRequest{URL: "https://example.com/", Method: "TRACE"}, traceZones},
		"protocol":           {TraceRequest{URL: "https://example.com/", Protocol: "SPDY/3"}, traceZones},
		"cookie header":      {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "Cookie", Value: "a=b"}}}, traceZones},
		"authorization":      {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "Authorization", Value: "Bearer x"}}}, traceZones},
		"bad header name":    {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "x y", Value: "1"}}}, traceZones},
		"control char value": {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "accept", Value: "a\x01b"}}}, traceZones},
		"non-ascii value":    {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "accept", Value: "é"}}}, traceZones},
		"long value":         {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "accept", Value: strings.Repeat("a", 513)}}}, traceZones},
		"duplicate header":   {TraceRequest{URL: "https://example.com/", Headers: []TraceHeader{{Name: "accept", Value: "a"}, {Name: "Accept", Value: "b"}}}, traceZones},
		"too many headers":   {TraceRequest{URL: "https://example.com/", Headers: many}, traceZones},
		"country":            {TraceRequest{URL: "https://example.com/", Country: "GBR"}, traceZones},
		"bot score high":     {TraceRequest{URL: "https://example.com/", BotScore: 100}, traceZones},
		"bot score negative": {TraceRequest{URL: "https://example.com/", BotScore: -1}, traceZones},
	} {
		if _, _, err := tc.req.build(tc.zones); err == nil {
			t.Errorf("%s: should be refused", name)
		}
		if _, err := CheckTraceRequest(tc.req, tc.zones); err == nil {
			t.Errorf("%s: CheckTraceRequest should refuse", name)
		}
	}
}

func traceSpec(t *testing.T, url string) TraceSpec {
	return TraceSpec{Options: Options{Profile: "acme", AccountID: fakeAccount, Dir: t.TempDir()},
		Request: TraceRequest{URL: url, Headers: []TraceHeader{{Name: "user-agent", Value: "curl/8.0"}}}, Zones: traceZones}
}

func leftoverBodies(t *testing.T, dir string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "trace-*.json"))
	return m
}

func TestTraceRunsAfterVerifiedDryRun(t *testing.T) {
	r, log := incidentRunner(t, "")
	spec := traceSpec(t, "https://www.example.com/wp-login.php")
	res := r.Trace(context.Background(), spec)
	if res.Error != "" {
		t.Fatalf("trace failed: %s", res.Error)
	}
	if res.Outcome != "blocked" || res.Acting == nil || res.Acting.RuleID != fakeRuleWP || res.Acting.Phase != "http_request_firewall_custom" {
		t.Errorf("outcome=%s acting=%+v", res.Outcome, res.Acting)
	}
	if res.Title != "Would be blocked by WAF custom rule “Block WordPress login”" || res.Zone != "example.com" || res.Source.Status != "found" {
		t.Errorf("title=%q zone=%s source=%+v", res.Title, res.Zone, res.Source)
	}
	if len(res.Matched) != 1 || len(res.Steps) != 2 || res.Note != TraceNote {
		t.Errorf("matched=%+v steps=%d", res.Matched, len(res.Steps))
	}
	cs := calls(t, log)
	if len(cs) != 2 || !strings.Contains(cs[0], "--dry-run") || strings.Contains(cs[1], "--dry-run") || !strings.Contains(cs[1], "--profile acme") {
		t.Errorf("calls = %q; want a dry-run then the real call", cs)
	}
	if left := leftoverBodies(t, spec.Dir); len(left) != 0 {
		t.Errorf("temp body files left behind: %v", left)
	}

	res = r.Trace(context.Background(), traceSpec(t, "https://www.example.com/"))
	if res.Outcome != "allowed" || res.Level != "ok" || res.Acting != nil {
		t.Errorf("unmatched trace = %s/%s %+v", res.Outcome, res.Level, res.Acting)
	}
}

func TestVerifiedTraceRefusals(t *testing.T) {
	for _, mode := range []string{"trace-get", "trace-url", "trace-account", "trace-body", "trace-nodry"} {
		t.Run(mode, func(t *testing.T) {
			r, log := incidentRunner(t, mode)
			spec := traceSpec(t, "https://www.example.com/wp-login.php")
			res := r.Trace(context.Background(), spec)
			if res.Error == "" || res.Outcome != "error" || res.Source.Status != "error" {
				t.Fatalf("want a refusal, got %s/%s %q", res.Outcome, res.Source.Status, res.Error)
			}
			if !strings.Contains(res.Error, "refusing") && !strings.Contains(res.Error, "could not verify") {
				t.Errorf("error = %q", res.Error)
			}
			for _, c := range calls(t, log) {
				if !strings.Contains(c, "--dry-run") {
					t.Errorf("the real trace must not run after a failed verification: %q", c)
				}
			}
			if left := leftoverBodies(t, spec.Dir); len(left) != 0 {
				t.Errorf("temp body files left behind: %v", left)
			}
		})
	}
}

func TestVerifiedTraceRefusesWithoutRunning(t *testing.T) {
	r := &Runner{Exe: "cf"} // never executed: every case is refused first
	good, _, err := TraceRequest{URL: "https://example.com/"}.build(traceZones)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		o    Options
		body traceBody
	}{
		"no account":        {Options{Dir: dir}, good},
		"bad account":       {Options{AccountID: "x", Dir: dir}, good},
		"no dir":            {Options{AccountID: fakeAccount}, good},
		"forwards upstream": {Options{AccountID: fakeAccount, Dir: dir}, traceBody{URL: good.URL, Method: "GET"}},
	} {
		if _, err := r.verifiedTrace(context.Background(), tc.o, tc.body); err == nil {
			t.Errorf("%s: should be refused", name)
		}
	}
	// An invalid request is refused by Trace before any call.
	res := r.Trace(context.Background(), TraceSpec{Options: Options{AccountID: fakeAccount, Dir: dir}, Request: TraceRequest{URL: "https://example.org/"}, Zones: traceZones})
	if res.Source.Status != "skipped" || !strings.Contains(res.Source.Detail, "refused") {
		t.Errorf("source = %+v", res.Source)
	}
	if !traceFileArg.MatchString("--body=@trace-123.json") || traceFileArg.MatchString("--body=@../x.json") || traceFileArg.MatchString("--body={}") {
		t.Error("traceFileArg must accept only the temp body file")
	}
	for _, u := range []string{"https://api.cloudflare.com/client/v4/accounts/" + fakeAccount + "/request-tracer/trace/x", "https://api.cloudflare.com/client/v4/zones/" + fakeAccount + "/request-tracer/trace", "http://api.cloudflare.com/client/v4/accounts/" + fakeAccount + "/request-tracer/trace"} {
		if traceAPI.MatchString(u) {
			t.Errorf("traceAPI must not match %s", u)
		}
	}
}

func TestTraceDenied(t *testing.T) {
	r, _ := incidentRunner(t, "trace-denied")
	res := r.Trace(context.Background(), traceSpec(t, "https://www.example.com/"))
	if res.Source.Status != "unavailable" || res.Source.Hint != traceHint {
		t.Errorf("source = %+v", res.Source)
	}
}

func TestParseTraceEnvelopeAndNesting(t *testing.T) {
	sc, steps, err := parseTrace([]byte(`{"result":{"status_code":403,"trace":[{"step_name":"ddos_l7","type":"phase","trace":[{"step_name":"` + fakeRuleAdmin + `","type":"rule","action":"execute","matched":true,"trace":[{"step_name":"` + fakeRuleWP + `","action":"js_challenge","matched":true,"description":"Nested"}]}]}]}}`))
	if err != nil || sc != 403 || len(steps) != 1 {
		t.Fatalf("sc=%d steps=%+v err=%v", sc, steps, err)
	}
	m := matchedSteps(steps)
	if len(m) != 2 || m[1].Phase != "ddos_l7" || m[1].RuleID != fakeRuleWP {
		t.Fatalf("matched = %+v", m)
	}
	if out, lvl, title, acting := traceOutcome(steps, m); out != "challenged" || lvl != "warn" || acting == nil || !strings.Contains(title, "HTTP DDoS rule “Nested”") {
		t.Errorf("outcome = %s %s %q", out, lvl, title)
	}
	if _, _, err := parseTrace([]byte("Created")); err == nil {
		t.Error("non-JSON output must be an error")
	}
	if out, _, _, _ := traceOutcome(nil, nil); out != "unknown" {
		t.Errorf("no steps = %s", out)
	}
}

func TestRaySimulation(t *testing.T) {
	res := &RayResult{
		Request:    &RayRequest{Host: "WWW.example.com", Path: "/wp-login.php", Query: "a=1", Method: "post", Protocol: "HTTP/2", UserAgent: "curl/8.0", ClientCountry: "gb", BotScore: "3"},
		Sources:    []*RaySource{{Key: "analytics", Status: "found", Rows: []map[string]any{{"clientRequestScheme": "http"}}}},
		Candidates: []RayRule{{ID: fakeRuleAdmin, Description: "Challenge admin"}, {ID: fakeRuleWP, Description: "Block WordPress login"}},
	}
	if !ShouldSimulate(res) {
		t.Fatal("found request without a logged rule should be simulated")
	}
	req, ok := RayTraceRequest(res)
	if !ok || req.URL != "http://www.example.com/wp-login.php?a=1" || req.Method != "POST" || req.Protocol != "HTTP/2" || req.Country != "GB" || req.BotScore != 3 ||
		len(req.Headers) != 1 || req.Headers[0].Value != "curl/8.0" {
		t.Errorf("trace request = %+v", req)
	}
	if _, _, err := req.build([]string{"example.com"}); err != nil {
		t.Errorf("the built request must validate: %v", err)
	}
	odd := &RayResult{Request: &RayRequest{Host: "example.com", UserAgent: "Mozilla/5.0 é", ClientCountry: "XX1", BotScore: "0", Method: "PROPFIND"}}
	req, _ = RayTraceRequest(odd)
	if len(req.Headers) != 0 || req.Country != "" || req.BotScore != 0 || req.Method != "GET" || req.URL != "https://example.com/" {
		t.Errorf("unusable values should be dropped: %+v", req)
	}
	spaced := &RayResult{Request: &RayRequest{Host: "example.com", Path: "/a b/é#x", Query: "q=a b"}}
	req, _ = RayTraceRequest(spaced)
	if req.URL != "https://example.com/a%20b/%C3%A9%23x?q=a%20b" {
		t.Errorf("logged path/query should be percent-encoded: %s", req.URL)
	}
	if _, _, err := req.build([]string{"example.com"}); err != nil {
		t.Errorf("encoded URL must validate: %v", err)
	}

	acting := TraceStep{RuleID: fakeRuleWP, Description: "Block WordPress login", Action: "block", Phase: "http_request_firewall_custom"}
	sim := &TraceResult{Outcome: "blocked", Title: "Would be blocked by WAF custom rule “Block WordPress login”", Acting: &acting, Matched: []TraceStep{acting}}
	ApplySimulation(res, sim)
	if res.Simulation != sim || len(sim.Confirms) != 1 || sim.Confirms[0] != fakeRuleWP {
		t.Errorf("confirms = %v", sim.Confirms)
	}
	notes := strings.Join(res.Notes, " ")
	if !strings.Contains(notes, "CURRENT configuration") || !strings.Contains(notes, "matched by simulation") {
		t.Errorf("notes = %q", notes)
	}
	if len(res.Flags) != 1 || !strings.Contains(res.Flags[0].Text, "Matched by simulation") {
		t.Errorf("flags = %+v", res.Flags)
	}

	for name, r := range map[string]*RayResult{
		"nil":        nil,
		"error":      {Error: "x", Request: &RayRequest{Host: "a"}},
		"no request": {},
		"rule known": {Request: &RayRequest{Host: "a"}, Rules: []RayRule{{ID: "x"}}},
	} {
		if ShouldSimulate(r) {
			t.Errorf("%s: should not simulate", name)
		}
	}
}

func TestParseRayList(t *testing.T) {
	ids, bad := ParseRayList("8f1a2b3c4d5e6f70-lhr, 8F1A2B3C4D5E6F70\nRay ID: 0123456789abcdef\n`fedcba9876543210-SJC`; nonsense cf-ray: 1111222233334444")
	want := []string{"8f1a2b3c4d5e6f70-LHR", "0123456789abcdef", "fedcba9876543210-SJC", "1111222233334444"}
	if strings.Join(ids, " ") != strings.Join(want, " ") {
		t.Errorf("ids = %v, want %v", ids, want)
	}
	if len(bad) != 1 || bad[0] != "nonsense" {
		t.Errorf("invalid = %v", bad)
	}
	if ids, bad := ParseRayList("  \n "); len(ids)+len(bad) != 0 {
		t.Errorf("blank input: %v %v", ids, bad)
	}
}

func TestBatchRowAndSummary(t *testing.T) {
	blocked := &RayResult{Input: "a", RayID: "a", Colo: "LHR", Zone: RayZone{Name: "example.com"},
		Verdict: RayVerdict{Outcome: "blocked", Level: "bad", Title: "Blocked"},
		Request: &RayRequest{Host: "www.example.com", Path: "/x", EdgeStatus: 403, Colo: "MAN", Time: "2026-11-04T11:17:20Z"},
		Rules:   []RayRule{{ID: fakeRuleWP, Description: "Block WP"}}}
	likely := &RayResult{Input: "b", RayID: "b", Verdict: RayVerdict{Outcome: "blocked", Level: "bad"},
		Candidates: []RayRule{{ID: "1", Description: "Other"}, {ID: "2", Description: "Block WP", Mentions: []string{"path /x"}}}}
	vague := &RayResult{Input: "c", RayID: "c", Verdict: RayVerdict{Outcome: "challenged", Level: "warn"},
		Candidates: []RayRule{{ID: "1"}, {ID: "2"}}}
	rows := []RayBatchRow{BatchRow(blocked), BatchRow(likely), BatchRow(vague)}
	if r := rows[0]; r.Colo != "MAN" || r.Host != "www.example.com" || r.EdgeStatus != 403 || r.Rule != "Block WP" || r.RuleSource != "logs" || r.Zone != "example.com" {
		t.Errorf("row 0 = %+v", r)
	}
	if r := rows[1]; r.Rule != "Block WP" || r.RuleSource != "likely" {
		t.Errorf("row 1 = %+v", r)
	}
	if r := rows[2]; r.Rule != "2 candidate rules" || r.RuleSource != "candidates" {
		t.Errorf("row 2 = %+v", r)
	}
	b := &RayBatch{Rows: rows, Invalid: []string{"zz"}}
	b.Tally()
	if got := b.Summary(); got != "3 rays · 2 blocked · 1 challenged · rules: Block WP ×2 · 1 invalid" {
		t.Errorf("summary = %q", got)
	}
}
