package suite

import (
	"testing"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

func ptr[T any](v T) *T { return &v }

func result(status int, headers []probe.Header, body string) *probe.RequestResult {
	hop := probe.Hop{URL: "https://example.com/", Status: status, Headers: headers, Body: body, Proto: "HTTP/2.0",
		Detect: probe.Detect(status, headers, body, ""), TLS: &probe.TLSSummary{Version: "TLS 1.3", Chain: []probe.CertInfo{{DaysLeft: 40}}}}
	return &probe.RequestResult{Hops: []probe.Hop{hop}}
}

func TestEvaluate(t *testing.T) {
	r := result(403, []probe.Header{{Name: "server", Value: "cloudflare"}, {Name: "cf-ray", Value: "abc-LHR"}, {Name: "cf-mitigated", Value: "challenge"}}, "")
	e := Expect{
		Status:        []int{403},
		CDN:           "cloudflare",
		Blocked:       ptr(true),
		BlockKind:     "challenge",
		Headers:       []HeaderExpect{{Name: "cf-ray"}, {Name: "server", Equals: "cloudflare"}, {Name: "x-missing", Absent: true}, {Name: "cf-ray", Matches: `-[A-Z]{3}$`}},
		TLSMinVersion: "1.2",
		CertMinDays:   30,
		Proto:         "HTTP/2",
	}
	for _, c := range Evaluate(e, r) {
		if !c.Pass {
			t.Errorf("expected pass: %s (actual %q)", c.Desc, c.Actual)
		}
	}
	bad := Expect{Status: []int{200}, Blocked: ptr(false), CertMinDays: 90, Headers: []HeaderExpect{{Name: "server", Contains: "nginx"}}}
	for _, c := range Evaluate(bad, r) {
		if c.Pass {
			t.Errorf("expected fail: %s", c.Desc)
		}
	}
}

func TestApplyDefaults(t *testing.T) {
	d := Defaults{BaseURL: "https://example.com/", Headers: []probe.Header{{Name: "X-A", Value: "1"}, {Name: "User-Agent", Value: "suite"}}, ResolveIP: "203.0.113.1", Insecure: true}
	r := ApplyDefaults(d, probe.RequestSpec{URL: "/path", Headers: []probe.Header{{Name: "user-agent", Value: "test"}}})
	if r.URL != "https://example.com/path" || r.ResolveIP != "203.0.113.1" || !r.Insecure {
		t.Fatalf("bad merge: %+v", r)
	}
	if len(r.Headers) != 2 || r.Headers[0].Name != "X-A" || r.Headers[1].Value != "test" {
		t.Fatalf("headers: %+v", r.Headers)
	}
}
