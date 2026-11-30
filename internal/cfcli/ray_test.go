package cfcli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	fakeRay       = "a5533634b9f37778"
	fakeCustomRS  = "11111111111111111111111111111111"
	fakeManagedRS = "22222222222222222222222222222222"
	fakeRuleWP    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fakeRuleAdmin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	fakeRuleOff   = "cccccccccccccccccccccccccccccccc"
)

// fakeRayCF answers the commands RayLookup issues. RAYSCOPE_FAKE_RAY picks the
// zone's plan: "free" (analytics only), "enterprise" (Logpull and Log
// Explorer too) or "evil" (a cf whose sql query dry-run isn't the analytics
// endpoint).
func fakeRayCF(args []string, words string) (int, bool) {
	plan := os.Getenv("RAYSCOPE_FAKE_RAY")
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
	switch {
	case words == "sql query":
		if dry {
			url := "https://api.cloudflare.com/client/v4/analytics/sql"
			if plan == "evil" {
				url = "https://api.cloudflare.com/client/v4/zones/" + fakeZoneID + "/dns_records"
			}
			fmt.Printf(`{"command":"cf sql query","method":"POST","url":%q}`, url)
			return 0, true
		}
		sql := ""
		for _, a := range args {
			if strings.HasPrefix(a, "SELECT ") {
				sql = a
			}
		}
		if flag("--scope-zone") != fakeZoneID || flag("--time-since") == "" || !strings.Contains(sql, "rayId = '"+fakeRay+"'") {
			return apiErr(fmt.Sprintf("bad analytics call %q", args))
		}
		fmt.Printf(`{"meta":[],"data":[{"rayId":%q,"timestamp":"2026-11-04 11:17:20","clientRequestHttpHost":"www.example.com","clientRequestPath":"/wp-login.php","edgeResponseStatus":"403","originResponseStatus":"0","securityAction":"block","requestSource":"eyeball","sampleInterval":"1","userAgent":"curl/8.0","zoneTag":%q}],"rows":1}`, fakeRay, fakeZoneID)
	case words == "logs rayid get "+fakeRay:
		if plan != "enterprise" {
			return apiErr("[1010] auth.forbidden\n│ 403 Forbidden · HTTP /zones/x/logs/rayids/" + fakeRay)
		}
		fmt.Printf(`{"RayID":%q,"ClientIP":"203.0.113.9","EdgeColoCode":"LHR","EdgePathingOp":"ban","EdgePathingSrc":"filterBasedFirewall"}`+"\n", fakeRay)
	case words == "logs received fields get":
		fmt.Print(`{"RayID":"string","ClientIP":"string","EdgeColoCode":"string"}`)
	case words == "logs datasets list":
		if plan != "enterprise" {
			return apiErr("[400] missing entitlement\n│ 403 Forbidden · HTTP /zones/x/logs/explorer/datasets")
		}
		fmt.Print(`[{"dataset":"http_requests","enabled":true},{"dataset":"firewall_events","enabled":true}]`)
	case words == "logs query":
		if dry {
			fmt.Printf(`{"command":"cf logs query","method":"POST","url":"https://api.cloudflare.com/client/v4/zones/%s/logs/explorer/query/sql"}`, flag("--zone"))
			return 0, true
		}
		b, err := os.ReadFile(flag("--file")) // relative to the per-customer dir
		if err != nil {
			return apiErr(err.Error())
		}
		sql := string(b)
		// Narrowed to ±15 minutes around the analytics timestamp.
		if !strings.Contains(sql, "'2026-11-04T11:02:20Z'") || !strings.Contains(sql, "'2026-11-04T11:32:20Z'") {
			return apiErr("unexpected window: " + sql)
		}
		switch {
		case strings.Contains(sql, "FROM http_requests"):
			fmt.Printf(`{"result":[{"rayid":%q,"clientrequesthost":"www.example.com","clientrequestpath":"/wp-login.php","clientrequestmethod":"POST","edgeresponsestatus":403,"originresponsestatus":0,"securityaction":"block","clientip":"203.0.113.9","edgecolocode":"LHR","edgestarttimestamp":"2026-11-04T11:17:20Z"}]}`, fakeRay)
		case strings.Contains(sql, "FROM firewall_events"):
			fmt.Printf(`[{"rayid":%q,"action":"log","source":"firewallManaged","ruleid":"","description":"","datetime":"2026-11-04T11:17:20Z"},{"rayid":%q,"action":"block","source":"firewallCustom","ruleid":%q,"rulesetid":%q,"description":"Block WordPress login","datetime":"2026-11-04T11:17:20Z"}]`, fakeRay, fakeRay, fakeRuleWP, fakeCustomRS)
		default:
			return apiErr("unexpected query " + sql)
		}
	case words == "rulesets list":
		fmt.Printf(`[{"id":%q,"kind":"zone","phase":"http_request_firewall_custom","name":"default"},{"id":%q,"kind":"managed","phase":"http_request_firewall_managed","name":"Cloudflare Managed Free Ruleset"}]`, fakeCustomRS, fakeManagedRS)
	case words == "rulesets get "+fakeCustomRS:
		fmt.Printf(`{"id":%q,"kind":"zone","phase":"http_request_firewall_custom","name":"default","rules":[`+
			`{"id":%q,"action":"managed_challenge","description":"Challenge admin","expression":"(http.request.uri.path contains \"/admin\")","enabled":true},`+
			`{"id":%q,"action":"block","description":"Block WordPress login","expression":"(http.request.uri.path contains \"/wp-login.php\")","enabled":true},`+
			`{"id":%q,"action":"block","description":"Old rule","expression":"(ip.src eq 192.0.2.1)","enabled":false}]}`, fakeCustomRS, fakeRuleAdmin, fakeRuleWP, fakeRuleOff)
	case words == "rulesets get "+fakeManagedRS:
		fmt.Printf(`{"id":%q,"kind":"managed","phase":"http_request_firewall_managed","name":"Cloudflare Managed Free Ruleset","rules":[]}`, fakeManagedRS)
	case words == "bot-management get":
		fmt.Print(`{"fight_mode":true,"ai_bots_protection":"block"}`)
	default:
		return 0, false
	}
	return 0, true
}

func rayRunner(t *testing.T, plan string) *Runner {
	t.Helper()
	r := fakeRunner(t, "1.0")
	t.Setenv("RAYSCOPE_FAKE_RAY", plan)
	return r
}

var fakeNow = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

func TestRayLookupFreePlanListsCandidateRules(t *testing.T) {
	r := rayRunner(t, "free")
	res := r.RayLookup(context.Background(), RaySpec{
		Options: Options{Profile: "acme", Dir: t.TempDir()},
		RayID:   fakeRay + "-lhr", Zone: "www.example.com", Now: fakeNow,
		Zones: []RayZone{{ID: fakeZoneID, Name: "example.com", Plan: "Free Website", AccountID: "0123456789abcdef0123456789abcdef"}},
	})
	if res.Error != "" {
		t.Fatalf("error: %s", res.Error)
	}
	if res.RayID != fakeRay || res.Colo != "LHR" || res.Zone.ID != fakeZoneID {
		t.Errorf("ray=%q colo=%q zone=%+v", res.RayID, res.Colo, res.Zone)
	}
	if v := res.Verdict; v.Outcome != "blocked" || v.Level != "bad" {
		t.Errorf("verdict = %+v, want blocked/bad", v)
	}
	status := map[string]string{}
	for _, s := range res.Sources {
		status[s.Key] = s.Status
	}
	want := map[string]string{"analytics": "found", "logpull": "unavailable", "logExplorer": "unavailable", "firewallEvents": "unavailable"}
	for k, v := range want {
		if status[k] != v {
			t.Errorf("source %s = %q, want %q", k, status[k], v)
		}
	}
	if q := res.Request; q == nil || q.Host != "www.example.com" || q.Path != "/wp-login.php" || q.EdgeStatus != 403 || q.OriginStatus == nil || *q.OriginStatus != 0 {
		t.Errorf("request = %+v", res.Request)
	}
	if len(res.Rules) != 0 {
		t.Errorf("no log names a rule, got rules %+v", res.Rules)
	}
	// Enabled block rules only; the one naming this path first.
	if len(res.Candidates) != 1 || res.Candidates[0].ID != fakeRuleWP || len(res.Candidates[0].Mentions) == 0 {
		t.Fatalf("candidates = %+v", res.Candidates)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "GraphQL") {
		t.Errorf("notes should explain the Security Events gap: %q", res.Notes)
	}
	if !strings.Contains(res.Verdict.Detail, "Likely WAF custom rule “Block WordPress login”") {
		t.Errorf("verdict should name the likely rule: %q", res.Verdict.Detail)
	}
	if res.Settings["bot_management.fight_mode"] != "on" || res.Settings["browser_check"] != "on" {
		t.Errorf("settings = %v", res.Settings)
	}
	if !strings.HasSuffix(res.DashboardURL, "/example.com/security/events") {
		t.Errorf("dashboard url = %q", res.DashboardURL)
	}
}

func TestRayLookupEnterpriseNamesTheRule(t *testing.T) {
	r := rayRunner(t, "enterprise")
	res := r.RayLookup(context.Background(), RaySpec{
		Options: Options{Profile: "acme", Dir: t.TempDir()},
		RayID:   "Ray ID: " + fakeRay, Zone: fakeZoneID, Now: fakeNow, NoChanges: true,
		Zones: []RayZone{{ID: fakeZoneID, Name: "example.com"}},
	})
	if res.Error != "" {
		t.Fatalf("error: %s", res.Error)
	}
	for _, s := range res.Sources {
		if s.Status != "found" {
			t.Errorf("source %s = %s (%s)", s.Key, s.Status, s.Detail)
		}
	}
	v := res.Verdict
	if v.Outcome != "blocked" || !strings.Contains(v.Title, "WAF custom rule “Block WordPress login”") {
		t.Errorf("verdict = %+v", v)
	}
	if len(res.Rules) != 1 || res.Rules[0].ID != fakeRuleWP || !res.Rules[0].Matched || !strings.Contains(res.Rules[0].Expression, "/wp-login.php") {
		t.Errorf("rules = %+v", res.Rules)
	}
	if len(res.Candidates) != 0 {
		t.Errorf("rule is known; candidates should be empty: %+v", res.Candidates)
	}
	q := res.Request
	if q == nil || q.Method != "POST" || q.ClientIP != "203.0.113.9" || q.Colo != "LHR" || q.EdgePathing != "ban/filterBasedFirewall" {
		t.Errorf("merged request = %+v", q)
	}
	if len(res.Events) != 2 || res.Events[1].SourceName != "WAF custom rule" {
		t.Errorf("events = %+v", res.Events)
	}
	if strings.Contains(strings.Join(res.Notes, " "), "GraphQL") {
		t.Errorf("logs named the rule; no Security Events note expected: %q", res.Notes)
	}
}

func TestRayLookupRefusesUnexpectedQueryEndpoint(t *testing.T) {
	r := rayRunner(t, "evil")
	res := r.RayLookup(context.Background(), RaySpec{Options: Options{Dir: t.TempDir()}, RayID: fakeRay, Zone: fakeZoneID, Now: fakeNow,
		Zones: []RayZone{{ID: fakeZoneID, Name: "example.com"}}})
	a := res.Sources[0]
	if a.Key != "analytics" || a.Status != "error" || !strings.Contains(a.Detail, "refusing") {
		t.Errorf("analytics source = %+v, want a refusal", a)
	}
}

func TestRayLookupWithoutZoneOrAccount(t *testing.T) {
	r := &Runner{Exe: "cf"} // never executed
	res := r.RayLookup(context.Background(), RaySpec{RayID: fakeRay})
	if res.Error == "" || res.Verdict.Outcome != "error" {
		t.Errorf("want an error asking for a zone, got %+v", res.Verdict)
	}
}

func TestParseRayID(t *testing.T) {
	for in, want := range map[string][2]string{
		"8f1a2b3c4d5e6f70":             {"8f1a2b3c4d5e6f70", ""},
		"8F1A2B3C4D5E6F70-lhr":         {"8f1a2b3c4d5e6f70", "LHR"},
		" Ray ID: 8f1a2b3c4d5e6f70 ":   {"8f1a2b3c4d5e6f70", ""},
		"cf-ray: 8f1a2b3c4d5e6f70-SJC": {"8f1a2b3c4d5e6f70", "SJC"},
		"`8f1a2b3c4d5e6f70`":           {"8f1a2b3c4d5e6f70", ""},
	} {
		id, colo, err := ParseRayID(in)
		if err != nil || id != want[0] || colo != want[1] {
			t.Errorf("ParseRayID(%q) = %q, %q, %v; want %q, %q", in, id, colo, err, want[0], want[1])
		}
	}
	for _, bad := range []string{"", "8f1a2b3c4d5e6f7", "8f1a2b3c4d5e6f70-LONDON", "zz1a2b3c4d5e6f70", "8f1a2b3c4d5e6f70'; DROP"} {
		if _, _, err := ParseRayID(bad); err == nil {
			t.Errorf("ParseRayID(%q) should fail", bad)
		}
	}
}

func TestQueriesRejectUnexpectedSQL(t *testing.T) {
	r := &Runner{Exe: "cf"} // never executed: validation fails first
	if _, err := r.analyticsQuery(context.Background(), Options{}, "SELECT * FROM x WHERE a = 'b'; DROP", "--scope-zone", fakeZoneID); err == nil {
		t.Error("analytics SQL with ; must be refused")
	}
	if _, err := r.analyticsQuery(context.Background(), Options{}, "SELECT 1", "--scope-zone", "x y"); err == nil {
		t.Error("unsafe flag value must be refused")
	}
	if _, err := r.explorerQuery(context.Background(), Options{Dir: t.TempDir()}, fakeZoneID, `SELECT "x" FROM y`); err == nil {
		t.Error("Log Explorer SQL with double quotes must be refused")
	}
	if _, err := r.explorerQuery(context.Background(), Options{Dir: t.TempDir()}, "not-a-zone", "SELECT 1"); err == nil {
		t.Error("bad zone id must be refused")
	}
}

func ip(n int) *int { return &n }

func TestExplain(t *testing.T) {
	for _, tc := range []struct {
		name    string
		req     *RayRequest
		events  []RayEvent
		outcome string
		by      string
	}{
		{"origin down", &RayRequest{EdgeStatus: 521, OriginStatus: ip(0)}, nil, "origin_error", "edge"},
		{"origin 404", &RayRequest{EdgeStatus: 404, OriginStatus: ip(404)}, nil, "origin_status", "origin"},
		{"edge 403, no rule", &RayRequest{EdgeStatus: 403, OriginStatus: ip(0)}, nil, "edge_error", "edge"},
		{"cached 403", &RayRequest{EdgeStatus: 403, OriginStatus: ip(0), CacheStatus: "hit"}, nil, "edge_error", "edge"},
		{"rate limited", &RayRequest{EdgeStatus: 429, OriginStatus: ip(0)}, nil, "rate_limited", "edge"},
		{"rate limit block", &RayRequest{EdgeStatus: 429, OriginStatus: ip(0), SecurityAction: "block"}, nil, "rate_limited", "edge"},
		{"origin unknown 404", &RayRequest{EdgeStatus: 404}, nil, "status", ""},
		{"origin unknown 429", &RayRequest{EdgeStatus: 429}, nil, "status", ""},
		{"origin unknown redirect", &RayRequest{EdgeStatus: 302}, nil, "redirect", ""},
		{"managed challenge", &RayRequest{EdgeStatus: 403, SecurityAction: "managedChallenge"}, nil, "challenged", "edge"},
		{"challenge passed", &RayRequest{EdgeStatus: 200, OriginStatus: ip(200), SecurityAction: "managedChallengeInteractiveSolved"}, nil, "ok", ""},
		{"challenge failed", &RayRequest{EdgeStatus: 403, SecurityAction: "jschallengeFailed"}, nil, "challenge_failed", "edge"},
		{"block from events", &RayRequest{EdgeStatus: 403}, []RayEvent{{Action: "log"}, {Action: "block", Source: "uaBlock"}}, "blocked", "edge"},
		{"redirect by edge", &RayRequest{EdgeStatus: 301, OriginStatus: ip(0)}, nil, "redirect", "edge"},
		{"ok", &RayRequest{EdgeStatus: 200, OriginStatus: ip(200)}, nil, "ok", ""},
		{"nothing", nil, nil, "not_found", ""},
	} {
		v := explain(tc.req, tc.events, nil)
		if v.Outcome != tc.outcome || v.By != tc.by {
			t.Errorf("%s: got %s/%s (%s), want %s/%s", tc.name, v.Outcome, v.By, v.Title, tc.outcome, tc.by)
		}
	}
	v := explain(&RayRequest{EdgeStatus: 403}, []RayEvent{{Action: "block", Source: "uaBlock", Description: "curl"}}, nil)
	if v.Title != "Blocked by Cloudflare — User Agent Blocking rule “curl”" {
		t.Errorf("title = %q", v.Title)
	}
}

func TestMentions(t *testing.T) {
	req := &RayRequest{Host: "www.example.com", Path: "/api/v1/users", UserAgent: "python-requests/2.31", ClientCountry: "RU", ClientASN: "13335"}
	got := strings.Join(mentions(`(http.host eq "www.example.com" and http.request.uri.path wildcard r"/api/*") or http.user_agent contains "python" or ip.src.country in {"RU"} or ip.src.asnum eq 13335`, req), "; ")
	for _, want := range []string{"host www.example.com", "path contains /api/", `user agent contains "python"`, "country RU", "ASN 13335"} {
		if !strings.Contains(got, want) {
			t.Errorf("mentions = %q, missing %q", got, want)
		}
	}
	if m := mentions(`ip.src.asnum eq 133350`, req); len(m) != 0 {
		t.Errorf("ASN must match whole numbers, got %v", m)
	}
	ipReq := &RayRequest{ClientIP: "1.2.3.4", Path: "/a"}
	if m := mentions(`ip.src in {11.2.3.45 1.2.3.40} or http.request.uri.path contains "/api/"`, ipReq); len(m) != 0 {
		t.Errorf("IP and path must match on boundaries, got %v", m)
	}
	if m := mentions(`ip.src in {1.2.3.4/32}`, ipReq); len(m) != 1 {
		t.Errorf("IP in a CIDR literal should count, got %v", m)
	}
}

func TestParseRows(t *testing.T) {
	for in, n := range map[string]int{
		``:                                  0,
		`[{"a":1},{"a":2}]`:                 2,
		`{"a":1}`:                           1,
		`{"result":[{"a":1},{"a":2}]}`:      2,
		`{}`:                                0,
		`[{}]`:                              0,
		`{"success":true,"errors":[]}`:      0,
		`{"success":true,"result":{"a":1}}`: 1,
		"{\"a\":1}\n{\"a\":2}\n":            2,
	} {
		if got := len(parseRows([]byte(in))); got != n {
			t.Errorf("parseRows(%q) = %d rows, want %d", in, got, n)
		}
	}
}

func TestEnabledDatasets(t *testing.T) {
	got, err := enabledDatasets([]byte(`[{"dataset":"http_requests","enabled":false},{"dataset":"firewall_events","enabled":true}]`))
	if err != nil || got["http_requests"] || !got["firewall_events"] {
		t.Errorf("enabledDatasets = %v, %v; want only firewall_events", got, err)
	}
	if got, _ := enabledDatasets([]byte(`["http_requests"]`)); !got["http_requests"] {
		t.Errorf("a bare dataset name should count as enabled: %v", got)
	}
}

func TestNotFoundVerdict(t *testing.T) {
	failed := []*RaySource{{Name: "a", Status: "unavailable", Detail: "403"}, {Name: "b", Status: "error"}, {Name: "c", Status: "skipped"}}
	if v := notFoundVerdict(explain(nil, nil, nil), failed); v.Outcome != "unavailable" {
		t.Errorf("nothing searched: outcome %q, want unavailable", v.Outcome)
	}
	some := append(failed, &RaySource{Name: "analytics", Status: "not_found"})
	if v := notFoundVerdict(explain(nil, nil, nil), some); v.Outcome != "not_found" || !strings.Contains(v.Detail, "Searched: analytics") {
		t.Errorf("partly searched: %+v", v)
	}
}
