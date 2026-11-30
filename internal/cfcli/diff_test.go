package cfcli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Fixture snapshots as they are stored on disk (JSON), so the diff is tested
// against the persisted shape.
const diffOld = `{
  "pulledAt": "2026-11-01T09:00:00Z", "full": true,
  "zones": [
    {"id": "za", "name": "example.com", "plan": "Pro Website", "aop": true,
     "settings": {"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on"},
     "records": [
       {"id": "r1", "type": "A", "name": "www.example.com", "content": "203.0.113.10", "proxied": true, "ttl": 1},
       {"id": "r2", "type": "A", "name": "mail.example.com", "content": "198.51.100.1", "ttl": 300},
       {"id": "r3", "type": "TXT", "name": "old.example.com", "content": "v=spf1 -all", "ttl": 300},
       {"type": "A", "name": "noid.example.com", "content": "198.51.100.9", "ttl": 300}
     ],
     "config": {
       "sections": {"rulesets": {"status": "ok"}, "certificatePacks": {"status": "ok"}, "pageRules": {"status": "ok"}, "dnssec": {"status": "ok"}},
       "rulesets": [{"id": "rs", "phase": "http_request_firewall_custom", "rules": [
         {"id": "ru1", "phase": "http_request_firewall_custom", "description": "Block admin", "action": "block", "expression": "(http.request.uri.path contains \"/admin\")", "enabled": true},
         {"id": "ru2", "phase": "http_request_firewall_custom", "description": "Log bots", "action": "log", "expression": "(cf.client.bot)", "enabled": true}
       ]}],
       "certificatePacks": [{"id": "cp1", "type": "universal", "status": "active", "hosts": ["example.com"], "expiresOn": "2026-11-20T00:00:00Z"}],
       "dnssec": {"status": "active"}
     }},
    {"id": "zc", "name": "gone.test", "records": []}
  ],
  "accounts": [{"id": "acc", "sections": {"tunnels": {"status": "ok"}, "pools": {"status": "ok"}},
    "tunnels": [{"id": "t1", "name": "office", "status": "healthy", "connections": 4}],
    "pools": [{"id": "p1", "name": "primary", "enabled": true, "health": "healthy"}]}]
}`

const diffNew = `{
  "pulledAt": "2026-11-05T09:00:00Z", "full": true,
  "zones": [
    {"id": "za", "name": "example.com", "plan": "Pro Website", "aop": false,
     "settings": {"ssl": "flexible", "min_tls_version": "1.2", "always_use_https": "on", "http3": "on"},
     "records": [
       {"id": "r1", "type": "A", "name": "www.example.com", "content": "203.0.113.10", "proxied": false, "ttl": 1},
       {"id": "r2", "type": "A", "name": "mail.example.com", "content": "198.51.100.2", "ttl": 300},
       {"id": "r4", "type": "CNAME", "name": "shop.example.com", "content": "shops.example.net", "proxied": true, "ttl": 1},
       {"id": "new-id", "type": "A", "name": "noid.example.com", "content": "198.51.100.9", "ttl": 60}
     ],
     "config": {
       "sections": {"rulesets": {"status": "ok"}, "certificatePacks": {"status": "ok"}, "pageRules": {"status": "unavailable"}, "dnssec": {"status": "ok"}},
       "rulesets": [{"id": "rs", "phase": "http_request_firewall_custom", "rules": [
         {"id": "ru1", "phase": "http_request_firewall_custom", "description": "Block admin", "action": "block", "expression": "(http.request.uri.path contains \"/admin\")", "enabled": false},
         {"id": "ru3", "phase": "http_request_firewall_custom", "description": "Challenge login", "action": "managed_challenge", "expression": "(http.request.uri.path eq \"/login\")", "enabled": true}
       ]}],
       "certificatePacks": [
         {"id": "cp1", "type": "universal", "status": "active", "hosts": ["example.com"], "expiresOn": "2027-02-18T00:00:00Z"},
         {"id": "cp2", "type": "advanced", "status": "pending_validation", "hosts": ["shop.example.com"]}
       ],
       "dnssec": {"status": "pending-disabled"}
     }},
    {"id": "zd", "name": "new.test", "plan": "Free Website", "records": [{"id": "x", "type": "A", "name": "new.test", "content": "192.0.2.1"}]}
  ],
  "accounts": [{"id": "acc", "sections": {"tunnels": {"status": "ok"}, "pools": {"status": "ok"}},
    "tunnels": [{"id": "t1", "name": "office", "status": "down"}],
    "pools": [{"id": "p1", "name": "primary", "enabled": true, "health": "unhealthy"}]}]
}`

func loadSnap(t *testing.T, s string) *Snapshot {
	t.Helper()
	var snap Snapshot
	if err := json.Unmarshal([]byte(s), &snap); err != nil {
		t.Fatal(err)
	}
	return &snap
}

func TestDiff(t *testing.T) {
	d := Diff(loadSnap(t, diffOld), loadSnap(t, diffNew))
	type key struct{ kind, op, item string }
	got := map[key]Change{}
	for _, c := range d.Changes {
		got[key{c.Kind, c.Op, c.Item}] = c
	}
	want := []struct {
		k      key
		zone   string
		before string
		after  string
		level  string
	}{
		{key{"zone", "added", "new.test"}, "new.test", "", "Free Website · 1 records", ""},
		{key{"zone", "removed", "gone.test"}, "gone.test", "0 records", "", "warn"},
		{key{"record", "changed", "A www.example.com"}, "example.com", "203.0.113.10 (proxied)", "203.0.113.10 (DNS only)", "warn"},
		{key{"record", "changed", "A mail.example.com"}, "example.com", "198.51.100.1 (DNS only) ttl 300", "198.51.100.2 (DNS only) ttl 300", ""},
		{key{"record", "changed", "A noid.example.com"}, "example.com", "198.51.100.9 (DNS only) ttl 300", "198.51.100.9 (DNS only) ttl 60", ""},
		{key{"record", "removed", "TXT old.example.com"}, "example.com", "v=spf1 -all ttl 300", "", ""},
		{key{"record", "added", "CNAME shop.example.com"}, "example.com", "", "shops.example.net (proxied)", ""},
		{key{"setting", "changed", "ssl"}, "example.com", "strict", "flexible", "warn"},
		{key{"aop", "changed", "Authenticated Origin Pulls"}, "example.com", "on", "off", "warn"},
		{key{"rule", "changed", "WAF custom rule “Block admin”"}, "example.com", "enabled true", "enabled false", "warn"},
		{key{"rule", "removed", "WAF custom rule “Log bots”"}, "example.com", "log when (cf.client.bot)", "", "warn"},
		{key{"rule", "added", "WAF custom rule “Challenge login”"}, "example.com", "", "managed_challenge when (http.request.uri.path eq \"/login\")", ""},
		{key{"certificate", "changed", "universal certificate example.com"}, "example.com", "expires 2026-11-20", "expires 2027-02-18 (renewed)", ""},
		{key{"certificate", "added", "advanced certificate shop.example.com"}, "example.com", "", "pending_validation", ""},
		{key{"dnssec", "changed", "DNSSEC"}, "example.com", "active", "pending-disabled", "warn"},
		{key{"tunnel", "changed", "office"}, "", "healthy", "down", "warn"},
		{key{"pool", "changed", "primary"}, "", "healthy", "unhealthy", "warn"},
	}
	for _, w := range want {
		c, ok := got[w.k]
		if !ok {
			t.Errorf("missing change %+v", w.k)
			continue
		}
		if c.Zone != w.zone || c.Before != w.before || c.After != w.after || c.Level != w.level {
			t.Errorf("%+v = zone %q before %q after %q level %q; want %q %q %q %q", w.k, c.Zone, c.Before, c.After, c.Level, w.zone, w.before, w.after, w.level)
		}
	}
	if len(d.Changes) != len(want) {
		for _, c := range d.Changes {
			t.Logf("change %+v", c)
		}
		t.Errorf("%d changes, want %d", len(d.Changes), len(want))
	}
	// A setting only the new pull read (http3) is not a change; a section
	// only one pull could read is listed, not diffed.
	if len(d.NotCompared) != 1 || !strings.Contains(d.NotCompared[0], "Page Rules (earlier ok, now unavailable)") {
		t.Errorf("notCompared = %v", d.NotCompared)
	}
	if d.Counts["added"] != 4 || d.Counts["removed"] != 3 || d.Counts["changed"] != 10 || d.Counts["notable"] != 9 {
		t.Errorf("counts = %v", d.Counts)
	}
	if !d.From.Equal(time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)) || d.Summary() != "4 added · 3 removed · 10 changed · 9 notable" {
		t.Errorf("from = %v summary = %q", d.From, d.Summary())
	}
}

func TestDiffQuickThenFull(t *testing.T) {
	old := loadSnap(t, diffOld)
	old.Full = false
	old.Accounts = nil
	for i := range old.Zones {
		old.Zones[i].Config = nil
	}
	d := Diff(old, loadSnap(t, diffNew))
	for _, c := range d.Changes {
		if c.Kind == "rule" || c.Kind == "certificate" || c.Kind == "tunnel" {
			t.Errorf("config compared against a quick pull: %+v", c)
		}
	}
	if len(d.NotCompared) == 0 || !strings.Contains(d.NotCompared[0], "earlier pull wasn't a full pull") {
		t.Errorf("notCompared = %v", d.NotCompared)
	}
}

func TestDiffIdentical(t *testing.T) {
	d := Diff(loadSnap(t, diffNew), loadSnap(t, diffNew))
	if !d.Empty() || d.Summary() != "no changes" {
		t.Errorf("identical snapshots: %+v", d)
	}
}

func TestSettingWeakened(t *testing.T) {
	for _, tc := range []struct {
		k, before, after string
		want             bool
	}{
		{"ssl", "strict", "full", true}, {"ssl", "flexible", "strict", false}, {"min_tls_version", "1.2", "1.0", true},
		{"min_tls_version", "1.0", "1.2", false}, {"always_use_https", "on", "off", true}, {"security_level", "high", "essentially_off", true},
		{"security_level", "low", "medium", false}, {"development_mode", "off", "on", true}, {"cache_level", "aggressive", "basic", false},
	} {
		if got := settingWeakened(tc.k, tc.before, tc.after); got != tc.want {
			t.Errorf("settingWeakened(%s, %s→%s) = %v", tc.k, tc.before, tc.after, got)
		}
	}
}
