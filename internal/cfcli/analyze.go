package cfcli

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// RecordCount is the total number of DNS records across all zones.
func (s *Snapshot) RecordCount() int {
	n := 0
	for _, z := range s.Zones {
		n += len(z.Records)
	}
	return n
}

// Counts returns how many records are proxied (orange cloud) and how many
// distinct non-Cloudflare IP addresses appear in A/AAAA record content.
// edge lists the customer's own Cloudflare-served prefixes (BYOIP / Magic
// Transit / Spectrum), which are not origins either.
func (s *Snapshot) Counts(edge ...netip.Prefix) (proxied, originIPs int) {
	seen := map[string]bool{}
	for _, z := range s.Zones {
		for _, r := range z.Records {
			if r.Proxied {
				proxied++
			}
			if (r.Type == "A" || r.Type == "AAAA") && !seen[r.Content] {
				if _, err := netip.ParseAddr(r.Content); err == nil && !probe.IsEdgeIP(r.Content, edge) {
					seen[r.Content] = true
				}
			}
		}
	}
	return proxied, len(seen)
}

// OriginCandidate is a hostname with the non-Cloudflare IPs found in its A/AAAA
// records — i.e. origin addresses visible in DNS (grey-cloud, or orange-cloud
// records whose content still points at the real origin).
type OriginCandidate struct {
	Zone    string   `json:"zone"`
	Host    string   `json:"host"`
	Proxied bool     `json:"proxied"`
	IPs     []string `json:"ips"`
}

// OriginCandidates lists hostnames whose A/AAAA records expose a
// non-Cloudflare IP. Proxied records that still name a real origin IP are the
// interesting case: the public resolver returns Cloudflare, but the record
// content (and historical DNS) reveals the origin. IPs in edge (the
// customer's BYOIP / Magic Transit / Spectrum prefixes) are skipped like
// Cloudflare's own ranges.
func (s *Snapshot) OriginCandidates(edge ...netip.Prefix) []OriginCandidate {
	byHost := map[string]*OriginCandidate{}
	var order []string
	for _, z := range s.Zones {
		for _, r := range z.Records {
			if r.Type != "A" && r.Type != "AAAA" {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(r.Content))
			if err != nil || probe.IsEdgeIP(r.Content, edge) {
				continue
			}
			c := byHost[r.Name]
			if c == nil {
				c = &OriginCandidate{Zone: z.Name, Host: r.Name}
				byHost[r.Name] = c
				order = append(order, r.Name)
			}
			if r.Proxied {
				c.Proxied = true
			}
			if !contains(c.IPs, ip.String()) {
				c.IPs = append(c.IPs, ip.String())
			}
		}
	}
	out := make([]OriginCandidate, 0, len(order))
	sort.Strings(order)
	for _, h := range order {
		c := byHost[h]
		sort.Strings(c.IPs)
		out = append(out, *c)
	}
	return out
}

// AllOriginIPs returns every distinct non-Cloudflare A/AAAA IP in the
// snapshot, also skipping the customer's edge prefixes.
func (s *Snapshot) AllOriginIPs(edge ...netip.Prefix) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range s.OriginCandidates(edge...) {
		for _, ip := range c.IPs {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	sort.Strings(out)
	return out
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
