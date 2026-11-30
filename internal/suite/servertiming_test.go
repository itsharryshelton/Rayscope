package suite

import (
	"testing"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

func TestServerTimingAssertions(t *testing.T) {
	cf := []probe.Header{{Name: "server", Value: "cloudflare"}, {Name: "cf-ray", Value: "abc-LHR"}}
	with := func(st string) []probe.Header {
		return append(append([]probe.Header{}, cf...), probe.Header{Name: "server-timing", Value: st})
	}
	cases := []struct {
		name    string
		headers []probe.Header
		expect  Expect
		pass    []bool
		actual  []string
	}{
		{"both within limits", with("cfEdge;dur=12,cfOrigin;dur=150"), Expect{MaxOriginMs: 200, MaxEdgeMs: 20}, []bool{true, true}, []string{"150ms", "12ms"}},
		{"origin too slow", with("cfEdge;dur=12,cfOrigin;dur=250"), Expect{MaxOriginMs: 200}, []bool{false}, []string{"250ms"}},
		{"edge too slow", with("edge;dur=40, origin;dur=10"), Expect{MaxEdgeMs: 20}, []bool{false}, []string{"40ms"}},
		{"equal is a pass", with("cfOrigin;dur=200"), Expect{MaxOriginMs: 200}, []bool{true}, []string{"200ms"}},
		{"missing metric fails", with(`cfCacheStatus;desc="HIT"`), Expect{MaxOriginMs: 200, MaxEdgeMs: 20}, []bool{false, false},
			[]string{"no cfOrigin in Server-Timing", "no cfEdge in Server-Timing"}},
		{"no server-timing at all", cf, Expect{MaxEdgeMs: 20}, []bool{false}, []string{"no cfEdge in Server-Timing"}},
		{"unset limits add no checks", with("cfOrigin;dur=999"), Expect{}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs := Evaluate(c.expect, result(200, c.headers, ""))
			if len(cs) != len(c.pass) {
				t.Fatalf("checks %+v", cs)
			}
			for i, ch := range cs {
				if ch.Pass != c.pass[i] || ch.Actual != c.actual[i] {
					t.Errorf("check %q: pass %v actual %q, want %v %q", ch.Desc, ch.Pass, ch.Actual, c.pass[i], c.actual[i])
				}
			}
		})
	}
}
