package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

func TestIPRedactor(t *testing.T) {
	r := newIPRedactor()
	for _, tc := range []struct{ in, want string }{
		{"origin 203.0.113.10 answered", "origin origin-1 answered"},
		{"again 203.0.113.10, then 198.51.100.7.", "again origin-1, then origin-2."},
		{"https://203.0.113.10:8443/path", "https://origin-1:8443/path"},
		{"pinned 203.0.113.10:443", "pinned origin-1:443"},
		{"v6 2001:db8::1 and [2001:db8::1]:443", "v6 origin-3 and [origin-3]:443"},
		{"mapped ::ffff:198.51.100.7", "mapped origin-2"},
		{"private 10.1.2.3", "private origin-4"},
		{"edge 104.16.132.229 and 2606:4700::6810:84e5", "edge 104.16.132.229 and 2606:4700::6810:84e5"},
		{"resolvers 1.1.1.1 8.8.8.8 2001:4860:4860::8888", "resolvers 1.1.1.1 8.8.8.8 2001:4860:4860::8888"},
		{"loopback 127.0.0.1 ::1", "loopback 127.0.0.1 ::1"},
		{"Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"},
		{"at 10:30:00 on 2026-11-05T10:30:00Z", "at 10:30:00 on 2026-11-05T10:30:00Z"},
		{"mac 00:1a:2b:3c:4d:5e fp AB:CD:EF:01:23:45:67:89:AB:CD", "mac 00:1a:2b:3c:4d:5e fp AB:CD:EF:01:23:45:67:89:AB:CD"},
		{"v1.2.3.4 and 1.2.3 and 120.5 ms", "v1.2.3.4 and 1.2.3 and 120.5 ms"},
		{"Ray 8f1a2b3c4d5e6f70-LHR", "Ray 8f1a2b3c4d5e6f70-LHR"},
	} {
		if got := r.Redact(tc.in); got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if r.Count() != 4 {
		t.Errorf("count = %d, want 4", r.Count())
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureEntries(t *testing.T) []store.Entry {
	t0 := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	hdrs := []probe.Header{{Name: "server", Value: "<script>alert(1)</script>"}, {Name: "cf-ray", Value: "8f1a2b3c4d5e6f70-LHR"}, {Name: "cf-mitigated", Value: "challenge"}}
	req := probe.RequestResult{
		Spec: probe.RequestSpec{Method: "GET", URL: "https://www.example.com/login?token=abc123&x=1", ResolveIP: "203.0.113.10",
			Headers: []probe.Header{{Name: "Authorization", Value: "Bearer supersecretvalue"}}},
		Hops: []probe.Hop{{URL: "https://www.example.com/login?token=abc123&x=1", Status: 403, Headers: hdrs, RemoteIP: "203.0.113.10",
			Detect: probe.Detect(403, hdrs, "", "")}},
	}
	expo := exposure.Result{Host: "www.example.com", BehindCF: true, EdgeStatus: 200, Exposed: true, Origins: []exposure.OriginProbe{
		{IP: "203.0.113.10", Verdict: "exposed", Detail: "203.0.113.10 served the site", Ports: []exposure.PortProbe{{Port: 443, Scheme: "https", Reached: true, Status: 200, ServesSiteBody: true}}},
		{IP: "198.51.100.7", Verdict: "unreachable"},
		{IP: "104.16.1.1", IsCloudflare: true, Verdict: "cloudflare"},
	}}
	origin := 0
	ray := cfcli.RayResult{RayID: "8f1a2b3c4d5e6f71-AMS", Colo: "AMS", Zone: cfcli.RayZone{Name: "example.com"},
		Verdict: cfcli.RayVerdict{Outcome: "blocked", Level: "bad", Title: "Blocked by a WAF custom rule", By: "edge"},
		Request: &cfcli.RayRequest{Host: "www.example.com", Path: "/admin", Method: "GET", ClientIP: "192.0.2.55", EdgeStatus: 403, OriginStatus: &origin, SecurityAction: "block"},
		Rules:   []cfcli.RayRule{{ID: "r1", Description: "Block admin", Action: "block", Expression: `http.request.uri.path eq "/admin"`}}}
	run := suite.Run{SuiteName: "Edge checks", Passed: 1, Failed: 1, Results: []suite.TestResult{
		{Name: "home", Pass: true, Status: 200, RayID: "8f1a2b3c4d5e6f72-LHR", Colo: "LHR"},
		{Name: "admin", Status: 200, Checks: []suite.Check{{Desc: "status in [403]", Actual: "200"}}},
	}}
	return []store.Entry{
		{ID: "e2", Kind: "exposure", Title: "Exposure · www.example.com", Status: "bad", CreatedAt: t0.Add(2 * time.Minute), Data: mustJSON(t, expo)},
		{ID: "e1", Kind: "request", Title: "GET https://www.example.com/login?token=abc123&x=1", Status: "bad", Source: "app", CreatedAt: t0,
			Summary: "403 · Cloudflare LHR", Data: mustJSON(t, req),
			Notes: []store.Note{{Author: "claude", Text: "Origin 203.0.113.10 is reachable <b>directly</b>", CreatedAt: t0}}},
		{ID: "e3", Kind: "ray", Title: "Ray 8f1a2b3c4d5e6f71-AMS · example.com", Status: "bad", CreatedAt: t0.Add(3 * time.Minute), Data: mustJSON(t, ray)},
		{ID: "e4", Kind: "suite", Title: "Suite Edge checks", Status: "bad", CreatedAt: t0.Add(4 * time.Minute), Data: mustJSON(t, run)},
		{ID: "e5", Kind: "dns", Title: "DNS example.com", Summary: "1.1.1.1 answered 198.51.100.7", Status: "ok", CreatedAt: t0.Add(5 * time.Minute), Data: json.RawMessage(`{"name":"example.com"}`)},
		{ID: "e6", Kind: "mystery", Title: "Something new", Summary: "plain summary", Status: "weird", CreatedAt: t0.Add(6 * time.Minute)},
	}
}

func TestBuildAndRender(t *testing.T) {
	rep := Build(fixtureEntries(t), Options{Customer: "Acme <Corp>", RedactOriginIPs: true, GeneratedAt: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)})
	if len(rep.Sections) != 6 || rep.Sections[0].ID != "e1" || rep.Sections[5].Status != "info" {
		t.Fatalf("sections not sorted/normalised: %+v", rep.Sections)
	}
	if rep.Title != "Edge review — Acme <Corp>" || rep.RedactedIPs != 3 {
		t.Errorf("title %q redacted %d", rep.Title, rep.RedactedIPs)
	}
	if !rep.From.Equal(time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)) || !rep.To.Equal(time.Date(2026, 11, 5, 10, 6, 0, 0, time.UTC)) {
		t.Errorf("period %v → %v", rep.From, rep.To)
	}
	var rays []string
	for _, r := range rep.Rays {
		rays = append(rays, r.RayID)
	}
	if strings.Join(rays, ",") != "8f1a2b3c4d5e6f70-LHR,8f1a2b3c4d5e6f71-AMS,8f1a2b3c4d5e6f72-LHR" {
		t.Errorf("ray appendix %v", rays)
	}

	md := Markdown(rep)
	page, err := HTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": md, "html": page} {
		for _, leak := range []string{"203.0.113.10", "198.51.100.7", "192.0.2.55", "abc123", "supersecretvalue", "<script>", "<b>"} {
			if strings.Contains(out, leak) {
				t.Errorf("%s contains %q", name, leak)
			}
		}
		for _, want := range []string{"origin-1", "origin-2", "origin-3", "104.16.1.1", "1.1.1.1", "8f1a2b3c4d5e6f71-AMS", "Block admin", "Something new", "plain summary", "token=REDACTED"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	// Same IP, same placeholder: the request's remote IP and the exposure's first origin.
	if !strings.Contains(md, "**Connected to:** origin-1") || !strings.Contains(md, "| origin-1 | exposed |") {
		t.Errorf("placeholder not stable across sections:\n%s", md)
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(page, "&lt;b&gt;directly&lt;/b&gt;") {
		t.Error("html did not escape untrusted values")
	}
	if strings.Contains(page, "<script") || strings.Contains(strings.ToLower(page), "javascript:") {
		t.Error("html report must not contain scripts")
	}
	if !strings.Contains(md, "&lt;script&gt;") {
		t.Error("markdown did not neutralise raw HTML")
	}

	plain := Markdown(Build(fixtureEntries(t), Options{RedactOriginIPs: false}))
	if !strings.Contains(plain, "203.0.113.10") || strings.Contains(plain, "origin-1") || strings.Contains(plain, "abc123") {
		t.Error("without redaction IPs should stay, secrets should still go")
	}
}

func TestMarkdownTableEscaping(t *testing.T) {
	r := &Report{Title: "t", Sections: []Section{{Title: "x", Status: "ok", Tables: []Table{{Title: "T", Columns: []string{"a", "b"},
		Rows: [][]string{{"pipe | here", "[link](javascript:alert(1))"}, {"multi\nline"}}}}}}}
	md := Markdown(r)
	for _, want := range []string{`pipe \| here`, `\[link\](javascript:alert(1))`, "| multi line |   |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

func TestParseWhen(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		in   string
		want time.Time
		err  bool
	}{
		{"", time.Time{}, false},
		{"now", now, false},
		{"7d", now.AddDate(0, 0, -7), false},
		{"2w", now.AddDate(0, 0, -14), false},
		{"24h", now.Add(-24 * time.Hour), false},
		{"90m", now.Add(-90 * time.Minute), false},
		{"2026-11-01", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), false},
		{"2026-11-01 09:30", time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC), false},
		{"2026-11-01T09:30:00Z", time.Date(2026, 11, 1, 9, 30, 0, 0, time.UTC), false},
		{"yesterday", time.Time{}, true},
		{"-3d", time.Time{}, true},
	} {
		got, err := ParseWhen(tc.in, now)
		if (err != nil) != tc.err || !got.Equal(tc.want) {
			t.Errorf("ParseWhen(%q) = %v, %v; want %v (err %v)", tc.in, got, err, tc.want, tc.err)
		}
	}
	if NormaliseFormat("HTML") != "html" || NormaliseFormat(".htm") != "html" || NormaliseFormat("markdown") != "md" || NormaliseFormat("") != "md" {
		t.Error("NormaliseFormat")
	}
}
