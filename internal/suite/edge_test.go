package suite

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

func TestEdgeAssertions(t *testing.T) {
	cf := result(403, []probe.Header{{Name: "server", Value: "cloudflare"}, {Name: "cf-ray", Value: "8f1a2b3c4d5e6f70-LHR"}, {Name: "cf-mitigated", Value: "challenge"}}, "")
	plain := result(200, []probe.Header{{Name: "server", Value: "nginx"}}, "")
	for _, tc := range []struct {
		name string
		e    Expect
		res  *probe.RequestResult
		pass bool
	}{
		{"mitigated contains", Expect{Mitigated: "challenge"}, cf, true},
		{"mitigated case-insensitive", Expect{Mitigated: "CHALL"}, cf, true},
		{"mitigated wrong value", Expect{Mitigated: "block"}, cf, false},
		{"mitigated absent", Expect{Mitigated: "challenge"}, plain, false},
		{"colo in list", Expect{Colo: []string{"man", "LHR"}}, cf, true},
		{"colo not in list", Expect{Colo: []string{"AMS"}}, cf, false},
		{"colo missing", Expect{Colo: []string{"LHR"}}, plain, false},
		{"ray present", Expect{RayPresent: ptr(true)}, cf, true},
		{"ray absent expected", Expect{RayPresent: ptr(false)}, plain, true},
		{"ray absent but present", Expect{RayPresent: ptr(false)}, cf, false},
		{"ray required but missing", Expect{RayPresent: ptr(true)}, plain, false},
	} {
		cs := Evaluate(tc.e, tc.res)
		if len(cs) != 1 {
			t.Fatalf("%s: %d checks", tc.name, len(cs))
		}
		if cs[0].Pass != tc.pass {
			t.Errorf("%s: pass = %v (%s, actual %q)", tc.name, cs[0].Pass, cs[0].Desc, cs[0].Actual)
		}
	}
	// No edge assertions → no extra checks.
	if cs := Evaluate(Expect{}, cf); len(cs) != 0 {
		t.Errorf("empty expect produced %d checks", len(cs))
	}
}

func TestJUnit(t *testing.T) {
	run := &Run{SuiteID: "edge-checks", SuiteName: "Edge <checks> & co", StartedAt: time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC), DurationMs: 1234,
		Results: []TestResult{
			{Name: "home", Pass: true, Status: 200, CDN: "Cloudflare", Colo: "LHR", RayID: "8f1a2b3c4d5e6f70-LHR", TotalMs: 120,
				Checks: []Check{{Desc: "status in [200]", Pass: true, Actual: "200"}},
				Result: &probe.RequestResult{Spec: probe.RequestSpec{URL: "https://www.example.com/"}}},
			{Name: "admin \"blocked\"", Status: 200, TotalMs: 80, Checks: []Check{
				{Desc: "status in [403]", Actual: "200"}, {Desc: "blocked = true", Actual: "<none>"}, {Desc: "CDN is Cloudflare", Pass: true}}},
			{Name: "skipped one", Skipped: true},
			{Name: "down\x01", Error: "dial tcp: connection refused", Checks: []Check{{Desc: "request completes", Actual: "dial tcp: connection refused"}}},
		}}
	out, err := JUnit(run)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.HasPrefix(s, `<?xml version="1.0" encoding="UTF-8"?>`) {
		t.Errorf("missing XML header: %.60s", s)
	}
	if strings.Contains(s, "<checks>") || !strings.Contains(s, "Edge &lt;checks&gt; &amp; co") || strings.ContainsRune(s, '\x01') {
		t.Errorf("not escaped:\n%s", s)
	}
	var doc junitSuites
	if err := xml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("output is not valid XML: %v\n%s", err, s)
	}
	if doc.Tests != 4 || doc.Failures != 1 || doc.Errors != 1 || doc.Skipped != 1 || doc.Time != "1.234" || len(doc.Suites) != 1 {
		t.Fatalf("totals: %+v", doc)
	}
	su := doc.Suites[0]
	if su.Name != "Edge <checks> & co" || su.Timestamp != "2026-11-05T10:00:00" || len(su.Cases) != 4 {
		t.Fatalf("suite: %+v", su)
	}
	c := su.Cases
	if c[0].Failure != nil || c[0].Classname != "rayscope.edge-checks" || c[0].Time != "0.120" ||
		!strings.Contains(c[0].SystemOut, "GET https://www.example.com/ · status 200 · Cloudflare LHR · cf-ray 8f1a2b3c4d5e6f70-LHR") {
		t.Errorf("passing case: %+v", c[0])
	}
	if c[1].Failure == nil || c[1].Failure.Message != "2 of 3 checks failed: status in [403] (got 200)" || !strings.Contains(c[1].Failure.Body, "FAIL  blocked = true — got: <none>") {
		t.Errorf("failing case: %+v", c[1].Failure)
	}
	if c[2].Skipped == nil || c[3].Error == nil || c[3].Error.Message != "dial tcp: connection refused" {
		t.Errorf("skip/error cases: %+v / %+v", c[2], c[3])
	}
}
