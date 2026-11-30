package exposure

import (
	"context"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

func TestAnalyseCustomerEdgePrefixes(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "site", true)
	cases := []struct {
		name     string
		prefixes []string
		ip       string
		verdict  string
		detail   string
	}{
		{"BYOIP prefix is edge", []string{"203.0.113.0/24"}, "203.0.113.10", "cloudflare", "customer's Cloudflare edge prefixes"},
		{"single IP prefix", []string{"203.0.113.10"}, "203.0.113.10", "cloudflare", "BYOIP"},
		{"outside the prefix is probed", []string{"203.0.113.0/24"}, "198.51.100.5", "exposed", ""},
		{"no prefixes", nil, "203.0.113.10", "exposed", ""},
		{"invalid prefixes ignored", []string{"nope"}, "203.0.113.10", "exposed", ""},
		{"Cloudflare's own range", []string{"203.0.113.0/24"}, "104.16.0.1", "cloudflare", "Cloudflare's ranges"},
	}
	for _, c := range cases {
		do := fakeDoer(map[string]*probe.RequestResult{"": edge, c.ip: hopResult(200, "", "site", false)})
		r := Analyse(context.Background(), do, Spec{Host: "x.example.com", OriginIPs: []string{c.ip}, EdgePrefixes: c.prefixes})
		o := r.Origins[0]
		if o.Verdict != c.verdict || !strings.Contains(o.Detail, c.detail) {
			t.Errorf("%s: verdict %q detail %q, want %q containing %q", c.name, o.Verdict, o.Detail, c.verdict, c.detail)
		}
		if (c.verdict == "cloudflare") != o.IsCloudflare {
			t.Errorf("%s: IsCloudflare = %v", c.name, o.IsCloudflare)
		}
	}
}
