package cfcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fxZoneA   = "aaaa0000aaaa0000aaaa0000aaaa0000"
	fxZoneB   = "bbbb0000bbbb0000bbbb0000bbbb0000"
	fxAccount = "acc00000acc00000acc00000acc00000"
	fxCustom  = "c0570000c0570000c0570000c0570000"
	fxManaged = "3a3a00003a3a00003a3a00003a3a0000"
	fxPool    = "9001000090010000900100009001000a"
	fxPool2   = "9002000090020000900200009002000b"
)

// fakeReader answers reads from a handler and records every command, so tests
// can check what a full pull asks cf for without running a process.
type fakeReader struct {
	mu       sync.Mutex
	calls    []string
	verified []string
	handle   func(o Options, args []string) (string, error)
}

func (f *fakeReader) do(o Options, out any, args []string, verified bool) error {
	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))
	if verified {
		f.verified = append(f.verified, strings.Join(args, " "))
	}
	f.mu.Unlock()
	s, err := f.handle(o, args)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(s), out)
}

func (f *fakeReader) getJSON(_ context.Context, o Options, out any, args ...string) error {
	return f.do(o, out, args, false)
}

func (f *fakeReader) verifiedJSON(_ context.Context, o Options, out any, args ...string) error {
	return f.do(o, out, args, true)
}

func flagOf(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

var errForbidden = errors.New("cf x: [10000] Authentication error 403 Forbidden")

// fxCF is a Pro zone (A) with everything configured and an account with a
// tunnel and pools, plus a zone (B) whose token can read almost nothing.
func fxCF(o Options, args []string) (string, error) {
	words := commandWords(args)
	zone := flagOf(args, "--zone")
	if zone == fxZoneB {
		switch {
		case strings.HasPrefix(words, "zones settings get"):
			return `{"value":"off"}`, nil
		case words == "dns dnssec get":
			return `{"status":"pending","algorithm":"13","key_tag":2371,"ds":"example.com. 3600 IN DS 2371 13 2 abc"}`, nil
		}
		return "", errForbidden
	}
	switch words {
	case "zones settings get development_mode":
		return `{"value":"on"}`, nil
	case "rulesets list":
		return fmt.Sprintf(`[{"id":%q,"kind":"zone","phase":"http_request_firewall_custom","name":"default"},
			{"id":%q,"kind":"zone","phase":"http_request_firewall_managed","name":"zone"},
			{"id":"efb7b8c949ac4650a09736fc376e9aee","kind":"managed","phase":"http_request_firewall_managed","name":"Cloudflare Managed Ruleset"},
			{"id":"dddd0000dddd0000dddd0000dddd0000","kind":"zone","phase":"ddos_l7","name":"ddos"}]`, fxCustom, fxManaged), nil
	case "rulesets get " + fxCustom:
		return fmt.Sprintf(`{"id":%q,"kind":"zone","phase":"http_request_firewall_custom","name":"default","rules":[
			{"id":"r1","ref":"r1ref","action":"block","description":"Block admin","expression":"(http.request.uri.path contains \"/admin\")","enabled":true},
			{"id":"r2","action":"managed_challenge","description":"Challenge all","expression":"true","enabled":true},
			{"id":"r3","action":"skip","description":"Old bypass","expression":"(ip.src eq 192.0.2.1)","enabled":false,"action_parameters":{"ruleset":"current","phases":["http_ratelimit"],"products":["bic","waf"]}}]}`, fxCustom), nil
	case "rulesets get " + fxManaged:
		return fmt.Sprintf(`{"id":%q,"kind":"zone","phase":"http_request_firewall_managed","rules":[
			{"id":"m1","action":"execute","expression":"true","enabled":true,"action_parameters":{"id":"efb7b8c949ac4650a09736fc376e9aee","overrides":{"rules":[{"id":"x","action":"log"}],"sensitivity_level":"low"}}}]}`, fxManaged), nil
	case "page-rules list":
		return `[{"id":"p1","targets":[{"target":"url","constraint":{"operator":"matches","value":"*example.com/legacy/*"}}],"actions":[{"id":"ssl","value":"flexible"},{"id":"forwarding_url","value":{"url":"https://example.com/new","status_code":301}}],"priority":1,"status":"active"}]`, nil
	case "workers routes list":
		return `[{"id":"w1","pattern":"example.com/api/*","script":"api-worker"}]`, nil
	case "load-balancers account list":
		return fmt.Sprintf(`[{"id":"lb1","name":"lb.example.com","enabled":true,"proxied":true,"steering_policy":"off","default_pools":[%q],"fallback_pool":%q}]`, fxPool, fxPool2), nil
	case "ssl certificate-packs list":
		return `[{"id":"cp1","type":"universal","status":"active","hosts":["example.com","*.example.com"],"certificate_authority":"google","validation_method":"txt","certificates":[{"expires_on":"2026-11-20T00:00:00Z"},{"expires_on":"2027-01-01T00:00:00Z"}]},
			{"id":"cp2","type":"advanced","status":"pending_validation","hosts":["shop.example.com"],"certificate_authority":"lets_encrypt","validation_method":"http","validation_errors":[{"message":"CAA record prevents issuance"}]}]`, nil
	case "custom-hostnames list":
		page := flagOf(args, "--page")
		if page == "1" {
			var b strings.Builder
			b.WriteString("[")
			for i := 0; i < 50; i++ {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, `{"id":"ch%d","hostname":"c%d.customer.test","status":"active","ssl":{"status":"active","method":"http"}}`, i, i)
			}
			b.WriteString("]")
			return b.String(), nil
		}
		return `[{"id":"chx","hostname":"bad.customer.test","status":"pending","verification_errors":["custom hostname does not CNAME to this zone."],"ssl":{"status":"validation_timed_out","method":"txt","validation_errors":[{"message":"TXT record not found"}]}}]`, nil
	case "dns dnssec get":
		return `{"status":"active","algorithm":13,"key_tag":1}`, nil
	case "bot-management get":
		return `{"fight_mode":true,"enable_js":false,"ai_bots_protection":"block","using_latest_model":true}`, nil
	case "tunnels list":
		if o.AccountID != fxAccount {
			return "", errors.New("wrong account")
		}
		return `[{"id":"t1","name":"office","tun_type":"cfd_tunnel","status":"healthy","connections":[{"colo_name":"LHR","client_version":"2026.9.0"},{"colo_name":"MAN","client_version":"2026.9.0"},{"colo_name":"LHR","is_pending_reconnect":true}]},
			{"id":"t2","name":"old-dc","tun_type":"cfd_tunnel","status":"down","conns_inactive_at":"2026-11-04T10:00:00Z"}]`, nil
	case "load-balancers pools list":
		return fmt.Sprintf(`[{"id":%q,"name":"primary","enabled":true,"origins":[{"name":"o1","address":"203.0.113.10","enabled":true,"weight":1},{"name":"o2","address":"203.0.113.11","enabled":true}]},
			{"id":%q,"name":"fallback","enabled":true,"origins":[{"name":"f1","address":"198.51.100.5","enabled":true}]}]`, fxPool, fxPool2), nil
	case "load-balancers pools health get " + fxPool:
		return fmt.Sprintf(`{"pool_id":%q,"pop_health":{"Amsterdam, NL":{"healthy":true,"origins":[{"203.0.113.10":{"healthy":true,"failure_reason":"No failures"}},{"203.0.113.11":{"healthy":false,"failure_reason":"TCP connection failed"}}]},"Dallas, US":{"healthy":false,"origins":[{"203.0.113.10":{"healthy":true}},{"203.0.113.11":{"healthy":false}}]}}}`, fxPool), nil
	case "load-balancers pools health get " + fxPool2:
		return fmt.Sprintf(`{"pool_id":%q,"pop_health":{"Amsterdam, NL":{"healthy":false,"origins":[{"198.51.100.5":{"healthy":false,"failure_reason":"HTTP timeout"}}]}}}`, fxPool2), nil
	case "rulesets entrypoint get http_request_redirect":
		return "", errors.New("cf rulesets entrypoint get: [10003] could not find entrypoint ruleset 404 Not Found")
	}
	if strings.HasPrefix(words, "zones settings get") {
		return `{"value":"on"}`, nil
	}
	return "", fmt.Errorf("cf %s: unknown or incomplete command (cf printed usage for `cf %s`)", words, words)
}

func fxZones() []Zone {
	return []Zone{
		{ID: fxZoneA, Name: "example.com", Plan: "Pro Website", AccountID: fxAccount, Settings: map[string]string{"ssl": "full"}},
		{ID: fxZoneB, Name: "locked.test", Plan: "Free Website", AccountID: fxAccount},
	}
}

func TestPullConfigReadsEverySection(t *testing.T) {
	f := &fakeReader{handle: fxCF}
	zones := fxZones()
	accts := pullConfig(context.Background(), f, PullSpec{Options: Options{Profile: "acme"}}, zones)

	a := zones[0].Config
	for _, k := range []string{SecRulesets, SecPageRules, SecWorkerRoutes, SecLoadBalancers, SecCertPacks, SecCustomHostnames, SecDNSSEC, SecBotManagement} {
		if s := a.Sections[k]; s.Status != "ok" {
			t.Errorf("zone A section %s = %+v, want ok", k, s)
		}
	}
	if got := zones[0].Settings; got["ssl"] != "full" || got["0rtt"] != "on" || got["development_mode"] != "on" {
		t.Errorf("settings = %v (existing ssl must be kept, extras added)", got)
	}
	if len(a.Rulesets) != 2 || a.Rulesets[0].Phase != "http_request_firewall_custom" || a.Rulesets[1].Phase != "http_request_firewall_managed" {
		t.Fatalf("rulesets = %+v", a.Rulesets)
	}
	if r := a.Rulesets[0].Rules[2]; r.Enabled || r.Phase != "http_request_firewall_custom" || !strings.Contains(r.Params, "skips the remaining custom rules") || !strings.Contains(r.Params, "products: bic, waf") {
		t.Errorf("skip rule = %+v", r)
	}
	if m := a.Rulesets[1].Rules[0]; m.Executes != CloudflareManagedRuleset || !strings.Contains(m.Params, "runs Cloudflare Managed Ruleset") || !strings.Contains(m.Params, "1 rule override(s)") {
		t.Errorf("execute rule = %+v", m)
	}
	if len(a.PageRules) != 1 || a.PageRules[0].Target != "*example.com/legacy/*" || a.PageRules[0].Actions[0] != "ssl=flexible" || !strings.Contains(a.PageRules[0].Actions[1], "301 → https://example.com/new") {
		t.Errorf("page rules = %+v", a.PageRules)
	}
	if len(a.WorkerRoutes) != 1 || a.WorkerRoutes[0].Script != "api-worker" {
		t.Errorf("worker routes = %+v", a.WorkerRoutes)
	}
	if cp := a.CertPacks[0]; cp.ExpiresOn == nil || !cp.ExpiresOn.Equal(time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)) || cp.CA != "google" {
		t.Errorf("cert pack = %+v (expiry should be the earliest certificate)", cp)
	}
	if cp := a.CertPacks[1]; len(cp.ValidationErrors) != 1 {
		t.Errorf("pending pack errors = %v", cp.ValidationErrors)
	}
	if n := len(a.CustomHostnames); n != 51 {
		t.Errorf("custom hostnames = %d, want 51 over two pages", n)
	}
	if ch := a.CustomHostnames[50]; ch.SSLStatus != "validation_timed_out" || len(ch.Errors) != 2 {
		t.Errorf("failing hostname = %+v", ch)
	}
	if a.DNSSEC == nil || a.DNSSEC.Status != "active" || a.DNSSEC.Algorithm != "13" {
		t.Errorf("dnssec = %+v", a.DNSSEC)
	}
	if a.BotManagement["fight_mode"] != "on" || a.BotManagement["ai_bots_protection"] != "block" {
		t.Errorf("bot management = %v", a.BotManagement)
	}

	// Zone B: plan/permission failures are "unavailable", never errors, and
	// what could be read still is.
	b := zones[1].Config
	for _, k := range []string{SecRulesets, SecPageRules, SecCertPacks, SecBotManagement} {
		if s := b.Sections[k]; s.Status != "unavailable" {
			t.Errorf("zone B section %s = %+v, want unavailable", k, s)
		}
	}
	if b.DNSSEC == nil || b.DNSSEC.Status != "pending" || b.Sections[SecDNSSEC].Status != "ok" {
		t.Errorf("zone B dnssec = %+v", b.DNSSEC)
	}
	if len(zones[1].Errors) != 0 {
		t.Errorf("unavailable sections should not be zone errors: %v", zones[1].Errors)
	}

	if len(accts) != 1 || accts[0].ID != fxAccount {
		t.Fatalf("accounts = %+v", accts)
	}
	ac := accts[0]
	if ac.Sections[SecBulkRedirects].Status != "ok" || len(ac.Rulesets) != 0 {
		t.Errorf("no bulk redirect entry point is ok/empty: %+v", ac.Sections[SecBulkRedirects])
	}
	if len(ac.Tunnels) != 2 || ac.Tunnels[0].Name != "office" || ac.Tunnels[0].Connections != 2 || strings.Join(ac.Tunnels[0].Colos, ",") != "LHR,MAN" || ac.Tunnels[1].InactiveAt == nil {
		t.Errorf("tunnels = %+v", ac.Tunnels)
	}
	var primary, fallback LBPool
	for _, p := range ac.Pools {
		switch p.ID {
		case fxPool:
			primary = p
		case fxPool2:
			fallback = p
		}
	}
	if primary.Health != "degraded" || fallback.Health != "unhealthy" {
		t.Errorf("pool health primary=%q fallback=%q", primary.Health, fallback.Health)
	}
	if o := primary.Origins[1]; o.Healthy == nil || *o.Healthy || !strings.Contains(o.Failure, "TCP connection failed") {
		t.Errorf("origin o2 = %+v", o)
	}
	if o := primary.Origins[0]; o.Healthy == nil || !*o.Healthy {
		t.Errorf("origin o1 = %+v", o)
	}

	// Only list/get verbs are ever issued, and the command cf may not have
	// (Workers routes) goes through the dry-run-verified path.
	for _, c := range f.calls {
		w := strings.Fields(commandWords(strings.Fields(c)))
		verb := w[len(w)-1]
		if len(w) >= 2 && (w[len(w)-2] == "get" || w[len(w)-2] == "list") {
			verb = w[len(w)-2] // positional after the verb (setting id, ruleset id, phase)
		}
		if verb != "get" && verb != "list" {
			t.Errorf("non-read command issued: %s", c)
		}
	}
	if len(f.verified) != 2 || !strings.HasPrefix(f.verified[0], "workers routes list") {
		t.Errorf("verified calls = %v", f.verified)
	}
}

func TestPullConfigUnsupportedCommand(t *testing.T) {
	f := &fakeReader{handle: func(o Options, args []string) (string, error) {
		if commandWords(args) == "workers routes list" {
			return "", errors.New("cf workers routes list: unknown or incomplete command (cf printed usage for `cf workers`)")
		}
		return fxCF(o, args)
	}}
	zones := fxZones()[:1]
	pullConfig(context.Background(), f, PullSpec{}, zones)
	if s := zones[0].Config.Sections[SecWorkerRoutes]; s.Status != "unsupported" {
		t.Errorf("workers routes = %+v, want unsupported", s)
	}
	for _, e := range zones[0].Errors {
		if strings.Contains(e, "workers") {
			t.Errorf("unsupported command should not be a zone error: %q", e)
		}
	}
}

func TestSectionStatus(t *testing.T) {
	for _, tc := range []struct {
		err  string
		want string
	}{
		{"cf page-rules list: [10000] Authentication error 403 Forbidden", "unavailable"},
		{"cf load-balancers account list: [1002] Load Balancing is not enabled for this zone", "unavailable"},
		{"cf custom-hostnames list: missing entitlement", "unavailable"},
		{"cf workers routes list: Unknown commands: routes, list", "unsupported"},
		{"cf dns dnssec get: timed out after 2m0s", "error"},
		{"cf ssl certificate-packs list: unexpected output (invalid character)", "error"},
	} {
		if got := sectionStatus(errors.New(tc.err)).Status; got != tc.want {
			t.Errorf("sectionStatus(%q) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestSummariseParams(t *testing.T) {
	names := map[string]string{"abc": "My ruleset"}
	for _, tc := range []struct {
		name   string
		action string
		ap, rl string
		want   []string
	}{
		{"execute with overrides", "execute", `{"id":"4814384a9e5d4991b9815dcfc25d2f1f","overrides":{"enabled":false,"categories":[{"category":"x"}]}}`, ``,
			[]string{"runs Cloudflare OWASP Core Ruleset", "ruleset disabled", "1 category override(s)"}},
		{"execute named by listing", "execute", `{"id":"abc"}`, ``, []string{"runs My ruleset"}},
		{"skip rulesets", "skip", `{"rulesets":["efb7b8c949ac4650a09736fc376e9aee"]}`, ``, []string{"skips rulesets: Cloudflare Managed Ruleset"}},
		{"redirect", "redirect", `{"from_value":{"status_code":308,"target_url":{"expression":"concat(\"https://\", http.host)"}}}`, ``, []string{"308 → concat("}},
		{"rate limit", "block", ``, `{"characteristics":["ip.src","cf.colo.id"],"period":60,"requests_per_period":100,"mitigation_timeout":600}`,
			[]string{"100 requests / 60s per ip.src + cf.colo.id, mitigation 600s"}},
		{"generic", "route", `{"host_header":"origin.example.com","origin":{"host":"o.example.net","port":8443}}`, ``,
			[]string{"host_header=origin.example.com", "origin.host=o.example.net", "origin.port=8443"}},
	} {
		var ap, rl map[string]any
		if tc.ap != "" {
			_ = json.Unmarshal([]byte(tc.ap), &ap)
		}
		if tc.rl != "" {
			_ = json.Unmarshal([]byte(tc.rl), &rl)
		}
		got := summariseParams(tc.action, ap, rl, names)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q missing %q", tc.name, got, w)
			}
		}
	}
}

// TestPullFullThroughFakeCF runs a full pull through the fake cf process, so
// Pull's wiring (Full implies settings, AccountID, Config) is covered too.
func TestPullFullThroughFakeCF(t *testing.T) {
	r := fakeRunner(t, "1.0")
	snap := r.Pull(context.Background(), PullSpec{Options: Options{Profile: "acme", Dir: t.TempDir()}, Full: true})
	if !snap.Full || len(snap.Zones) != 1 {
		t.Fatalf("full=%v zones=%d errors=%v", snap.Full, len(snap.Zones), snap.Errors)
	}
	z := snap.Zones[0]
	if z.Config == nil {
		t.Fatal("no config on a full pull")
	}
	if z.Settings["ssl"] != "on" || z.Settings["0rtt"] != "on" {
		t.Errorf("full pull should read base and extra settings: %v", z.Settings)
	}
	if s := z.Config.Sections[SecWorkerRoutes]; s.Status != "unsupported" {
		t.Errorf("workers routes via fake cf = %+v, want unsupported", s)
	}
	for _, k := range []string{SecRulesets, SecPageRules, SecCertPacks, SecDNSSEC} {
		if _, ok := z.Config.Sections[k]; !ok {
			t.Errorf("section %s missing", k)
		}
	}
	// Old snapshots (no config fields) still load.
	var old Snapshot
	if err := json.Unmarshal([]byte(`{"pulledAt":"2026-01-01T00:00:00Z","zones":[{"id":"z","name":"a.test","records":[]}]}`), &old); err != nil || old.Full || old.Zones[0].Config != nil {
		t.Errorf("old snapshot: %v %+v", err, old)
	}
}
