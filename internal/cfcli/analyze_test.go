package cfcli

import (
	"net/netip"
	"strings"
	"testing"
)

func TestOriginCandidatesEdgePrefixes(t *testing.T) {
	s := &Snapshot{Zones: []Zone{{Name: "example.com", Records: []Record{
		{Type: "A", Name: "www.example.com", Content: "203.0.113.10", Proxied: true}, // BYOIP: edge
		{Type: "A", Name: "origin.example.com", Content: "198.51.100.5"},
		{Type: "AAAA", Name: "v6.example.com", Content: "2001:db8:1::10"}, // BYOIP v6: edge
		{Type: "A", Name: "cf.example.com", Content: "104.16.1.1"},
	}}}}
	edge := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}
	cases := []struct {
		name    string
		edge    []netip.Prefix
		hosts   string
		origins int
	}{
		{"no customer prefixes", nil, "origin.example.com v6.example.com www.example.com", 3},
		{"customer prefixes are edge", edge, "origin.example.com", 1},
	}
	for _, c := range cases {
		var hosts []string
		for _, cd := range s.OriginCandidates(c.edge...) {
			hosts = append(hosts, cd.Host)
		}
		if got := strings.Join(hosts, " "); got != c.hosts {
			t.Errorf("%s: candidates = %q, want %q", c.name, got, c.hosts)
		}
		if _, n := s.Counts(c.edge...); n != c.origins {
			t.Errorf("%s: Counts origins = %d, want %d", c.name, n, c.origins)
		}
		if ips := s.AllOriginIPs(c.edge...); len(ips) != c.origins {
			t.Errorf("%s: AllOriginIPs = %v", c.name, ips)
		}
	}
}
