package service

import (
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

func TestCacheEntry(t *testing.T) {
	ttl := int64(7200)
	cases := []struct {
		name    string
		res     probe.CacheResult
		status  string
		summary []string
	}{
		{"warmed", probe.CacheResult{URL: "https://x.test/a.css", Progression: "MISS → HIT → HIT", CDN: "Cloudflare", Colos: []string{"LHR"},
			TTL: &probe.EdgeTTL{Seconds: &ttl}, Flags: []probe.Flag{{Level: "ok", Text: "MISS → HIT → HIT"}}},
			"ok", []string{"MISS → HIT → HIT", "Cloudflare LHR", "edge TTL 2h"}},
		{"bypass with cause", probe.CacheResult{URL: "https://x.test/", Progression: "BYPASS → BYPASS", CDN: "Cloudflare",
			Findings: []probe.CacheFinding{{Level: "bad", Title: "Set-Cookie on the response prevents caching"}},
			Flags:    []probe.Flag{{Level: "warn"}, {Level: "bad"}}},
			"bad", []string{"BYPASS → BYPASS", "Set-Cookie on the response prevents caching"}},
		{"error", probe.CacheResult{URL: "https://x.test/", Progression: "ERR", Error: "dial tcp: refused", Spec: probe.CacheSpec{ResolveIP: "203.0.113.1"}},
			"bad", []string{"ERR", "dial tcp: refused"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := cacheEntry(&c.res)
			if e.Kind != "cache" || e.Status != c.status || e.Title != "Cache "+c.res.URL {
				t.Fatalf("entry %+v", e)
			}
			for _, s := range c.summary {
				if !strings.Contains(e.Summary, s) {
					t.Errorf("summary %q missing %q", e.Summary, s)
				}
			}
			if c.res.Spec.ResolveIP != "" && (len(e.Tags) != 1 || e.Tags[0] != "resolve:203.0.113.1") {
				t.Errorf("tags %v", e.Tags)
			}
		})
	}
}
