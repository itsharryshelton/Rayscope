package cfcli

import (
	"context"
	"strings"
	"testing"
	"time"
)

var auditNow = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

// fxSnapshot is a full pull of the fixture account plus DNS records.
func fxSnapshot(t *testing.T) *Snapshot {
	t.Helper()
	zones := fxZones()
	off := false
	zones[0].AOP = &off
	zones[0].Records = []Record{
		{ID: "1", Type: "A", Name: "www.example.com", Content: "203.0.113.10", Proxied: true},
		{ID: "2", Type: "A", Name: "mail.example.com", Content: "203.0.113.10"},        // publishes www's origin
		{ID: "3", Type: "A", Name: "dev.example.com", Content: "198.51.100.7"},         // sensitive, grey
		{ID: "4", Type: "A", Name: "staging-api.example.com", Content: "198.51.100.8"}, // sensitive, grey
		{ID: "5", Type: "A", Name: "devops.example.com", Content: "198.51.100.9"},      // not a sensitive label
		{ID: "6", Type: "A", Name: "vpn.example.com", Content: "10.0.0.5"},             // private: not exposed
		{ID: "7", Type: "CNAME", Name: "api.example.com", Content: "lb.example.net", Proxied: true},
	}
	accts := pullConfig(context.Background(), &fakeReader{handle: fxCF}, PullSpec{}, zones)
	return &Snapshot{Full: true, Zones: zones, Accounts: accts}
}

func findingsByID(fs []Finding) map[string][]Finding {
	out := map[string][]Finding{}
	for _, f := range fs {
		out[f.ID] = append(out[f.ID], f)
	}
	return out
}

func TestAuditFullSnapshot(t *testing.T) {
	fs := AuditAt(fxSnapshot(t), auditNow)
	by := findingsByID(fs)
	want := []struct {
		id, sev, zone, host, text string
	}{
		{"ssl.full", "warn", "example.com", "", "Full (strict)"},
		{"dev_mode.on", "warn", "example.com", "", "Development Mode"},
		{"dns.origin-leak", "bad", "example.com", "mail.example.com", "origin of proxied www.example.com"},
		{"aop.off", "bad", "example.com", "", "mail.example.com → 203.0.113.10"},
		{"waf.custom.catch-all", "warn", "example.com", "", "Challenge all"},
		{"waf.custom.disabled", "info", "example.com", "", "Old bypass"},
		{"page_rule.weakens", "warn", "example.com", "*example.com/legacy/*", "lowers SSL/TLS mode to flexible"},
		{"page_rule.legacy", "info", "example.com", "", "1 active legacy Page Rule"},
		{"cert.expiry", "warn", "example.com", "example.com", "expires in 14 days"},
		{"cert.pending", "warn", "example.com", "shop.example.com", "CAA record prevents issuance"},
		{"saas.validation", "bad", "example.com", "bad.customer.test", "validation_timed_out"},
		{"dnssec.pending", "warn", "locked.test", "", "DS record"},
		{"lb.pool.degraded", "warn", "example.com", "primary", "TCP connection failed"},
		{"lb.pool.unhealthy", "bad", "example.com", "fallback", "used by lb.example.com"},
		{"tunnel.down", "bad", "", "old-dc", "since 2026-11-04"},
	}
	for _, w := range want {
		got := by[w.id]
		if len(got) == 0 {
			t.Errorf("missing finding %s", w.id)
			continue
		}
		f := got[0]
		text := f.Title + " " + f.Detail
		if f.Severity != w.sev || f.Zone != w.zone || (w.host != "" && f.Host != w.host) || !strings.Contains(text, w.text) {
			t.Errorf("%s = %+v; want severity %s zone %q host %q containing %q", w.id, f, w.sev, w.zone, w.host, w.text)
		}
	}
	// Sensitive grey records: dev and staging-api, not devops or a private IP.
	var hosts []string
	for _, f := range by["dns.sensitive-grey"] {
		hosts = append(hosts, f.Host)
	}
	if strings.Join(hosts, ",") != "dev.example.com,staging-api.example.com" {
		t.Errorf("sensitive grey hosts = %v", hosts)
	}
	// The managed ruleset is deployed on the Pro zone: no managed finding there.
	for _, f := range by["waf.managed.none"] {
		if f.Zone == "example.com" {
			t.Errorf("unexpected %+v", f)
		}
	}
	// Zone B couldn't read most sections: they're "not checked", not judged.
	var notB *Finding
	for i, f := range by["not-checked"] {
		if f.Zone == "locked.test" {
			notB = &by["not-checked"][i]
		}
	}
	if notB == nil || !strings.Contains(notB.Detail, "Rules (rulesets) (unavailable") || !strings.Contains(notB.Detail, "Certificate packs (unavailable") {
		t.Errorf("zone B not-checked = %+v", notB)
	}
	if len(by["not-checked.full"]) != 0 {
		t.Error("full snapshot must not report not-checked.full")
	}
	// Worst first, and every docs link points at Cloudflare's docs.
	for i := 1; i < len(fs); i++ {
		if severityRank[fs[i-1].Severity] > severityRank[fs[i].Severity] {
			t.Errorf("findings not sorted by severity at %d: %s after %s", i, fs[i].Severity, fs[i-1].Severity)
		}
	}
	for _, f := range fs {
		if f.DocsURL != "" && !strings.HasPrefix(f.DocsURL, "https://developers.cloudflare.com/") {
			t.Errorf("%s docs url %q", f.ID, f.DocsURL)
		}
		if f.Severity != "bad" && f.Severity != "warn" && f.Severity != "info" {
			t.Errorf("%s severity %q", f.ID, f.Severity)
		}
	}
}

func TestAuditSettings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings map[string]string
		wantID   string
		wantSev  string
	}{
		{"ssl off", map[string]string{"ssl": "off"}, "ssl.off", "bad"},
		{"ssl flexible", map[string]string{"ssl": "flexible"}, "ssl.flexible", "bad"},
		{"ssl full", map[string]string{"ssl": "full"}, "ssl.full", "warn"},
		{"ssl strict", map[string]string{"ssl": "strict"}, "", ""},
		{"tls 1.0", map[string]string{"min_tls_version": "1.0"}, "tls.min", "warn"},
		{"tls 1.1", map[string]string{"min_tls_version": "1.1"}, "tls.min", "warn"},
		{"tls 1.2", map[string]string{"min_tls_version": "1.2"}, "", ""},
		{"https off", map[string]string{"always_use_https": "off"}, "https.always", "warn"},
		{"security off", map[string]string{"security_level": "essentially_off"}, "security_level.off", "warn"},
		{"under attack", map[string]string{"security_level": "under_attack"}, "security_level.under_attack", "info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := &Snapshot{Zones: []Zone{{Name: "a.test", Settings: tc.settings}}}
			by := findingsByID(AuditAt(snap, auditNow))
			for id := range by {
				if id != tc.wantID && id != "not-checked" && id != "not-checked.full" {
					t.Errorf("unexpected finding %s", id)
				}
			}
			if tc.wantID != "" && (len(by[tc.wantID]) != 1 || by[tc.wantID][0].Severity != tc.wantSev) {
				t.Errorf("finding %s = %+v, want severity %s", tc.wantID, by[tc.wantID], tc.wantSev)
			}
			if len(by["not-checked.full"]) != 1 {
				t.Error("a non-full snapshot should say the full config wasn't checked")
			}
		})
	}
}

func TestAuditManagedRulesPlanAware(t *testing.T) {
	exec := func(id string, enabled bool) Rule {
		return Rule{ID: "m", Phase: "http_request_firewall_managed", Action: "execute", Executes: id, Enabled: enabled}
	}
	for _, tc := range []struct {
		name    string
		plan    string
		rules   []Rule
		wantID  string
		wantSev string
	}{
		{"free none", "Free Website", nil, "waf.managed.none", "info"},
		{"free deployed", "Free Website", []Rule{exec(FreeManagedRuleset, true)}, "", ""},
		{"pro none", "Pro Website", nil, "waf.managed.none", "warn"},
		{"pro disabled", "Pro Website", []Rule{exec(CloudflareManagedRuleset, false)}, "waf.managed.none", "warn"},
		{"pro free only", "Pro Website", []Rule{exec(FreeManagedRuleset, true)}, "waf.managed.partial", "info"},
		{"business full", "Business Website", []Rule{exec(CloudflareManagedRuleset, true)}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := Zone{Name: "a.test", Plan: tc.plan, Config: &ZoneConfig{Sections: map[string]Section{SecRulesets: {Status: "ok"}},
				Rulesets: []Ruleset{{Phase: "http_request_firewall_managed", Rules: tc.rules}}}}
			by := findingsByID(AuditAt(&Snapshot{Full: true, Zones: []Zone{z}}, auditNow))
			for _, id := range []string{"waf.managed.none", "waf.managed.partial"} {
				if id == tc.wantID {
					if len(by[id]) != 1 || by[id][0].Severity != tc.wantSev {
						t.Errorf("%s = %+v, want %s", id, by[id], tc.wantSev)
					}
				} else if len(by[id]) != 0 {
					t.Errorf("unexpected %s: %+v", id, by[id])
				}
			}
		})
	}
}

func TestAuditCertExpiryBands(t *testing.T) {
	for _, tc := range []struct {
		days float64
		sev  string
	}{{45, ""}, {29, "warn"}, {6, "bad"}, {-1, "bad"}} {
		exp := auditNow.Add(time.Duration(tc.days*24) * time.Hour)
		z := Zone{Name: "a.test", Config: &ZoneConfig{Sections: map[string]Section{SecCertPacks: {Status: "ok"}},
			CertPacks: []CertPack{{ID: "c", Type: "universal", Status: "active", Hosts: []string{"a.test"}, ExpiresOn: &exp}}}}
		got := findingsByID(AuditAt(&Snapshot{Full: true, Zones: []Zone{z}}, auditNow))["cert.expiry"]
		switch {
		case tc.sev == "" && len(got) != 0:
			t.Errorf("%v days: unexpected %+v", tc.days, got)
		case tc.sev != "" && (len(got) != 1 || got[0].Severity != tc.sev):
			t.Errorf("%v days: got %+v, want %s", tc.days, got, tc.sev)
		}
	}
}

func TestSensitiveName(t *testing.T) {
	for host, want := range map[string]bool{
		"admin.example.com": true, "ssh.example.com": true, "staging2.example.com": true, "dev-api.example.com": true,
		"origin.example.com": true, "cpanel.example.com": true, "ftp.eu.example.com": true,
		"www.example.com": false, "example.com": false, "devops.example.com": false, "adminton.example.com": false, "shop.example.com": false,
	} {
		if got := sensitiveName(host, "example.com"); got != want {
			t.Errorf("sensitiveName(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCatchAll(t *testing.T) {
	for expr, want := range map[string]bool{
		"true": true, "(true)": true, `(http.request.uri.path contains "/")`: true, `http.request.uri.path wildcard "/*"`: true,
		`(http.request.uri.path contains "/admin")`: false, `(ip.src eq 192.0.2.1)`: false, `(http.host eq "a.test")`: false,
	} {
		if got := catchAll.MatchString(expr); got != want {
			t.Errorf("catchAll(%q) = %v, want %v", expr, got, want)
		}
	}
}
