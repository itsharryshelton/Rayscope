package service

import (
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/exposure"
)

func TestExposureSummary(t *testing.T) {
	res := func(edge int, verdicts ...string) *exposure.Result {
		r := &exposure.Result{BehindCF: true, EdgeStatus: edge}
		for _, v := range verdicts {
			r.Origins = append(r.Origins, exposure.OriginProbe{Verdict: v})
			if v == "exposed" {
				r.Exposed = true
			}
		}
		return r
	}
	cases := []struct {
		name      string
		r         *exposure.Result
		want      []string
		forbidden []string
	}{
		{"http-only parking", res(521, "reachable"),
			[]string{"answers off-Cloudflare", "1 reachable on :80", "1 IP(s) tested", "edge 521"}, []string{"protected"}},
		{"all unreachable", res(200, "unreachable", "unreachable"),
			[]string{"no direct response", "2 unreachable", "2 IP(s) tested"}, []string{"protected", "edge"}},
		{"exposed mix", res(200, "exposed", "unreachable", "cloudflare"),
			[]string{"ORIGIN EXPOSED", "1 exposed, 1 unreachable", "2 IP(s) tested"}, nil},
		{"inconclusive", res(200, "inconclusive"),
			[]string{"answers off-Cloudflare", "1 inconclusive"}, []string{"protected"}},
		{"edge only", res(200), []string{"edge only"}, nil},
	}
	for _, c := range cases {
		got := exposureSummary(c.r)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: summary %q missing %q", c.name, got, w)
			}
		}
		for _, f := range c.forbidden {
			if strings.Contains(got, f) {
				t.Errorf("%s: summary %q must not contain %q", c.name, got, f)
			}
		}
	}
}
