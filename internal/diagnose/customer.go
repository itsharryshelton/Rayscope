package diagnose

import (
	"net/netip"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
)

// FromSnapshot finds what a customer's pulled Cloudflare snapshot says about
// host: the zone serving it (with its SSL/TLS mode, Always Use HTTPS and
// Authenticated Origin Pulls) and the origin addresses its DNS records point
// at. CNAMEs are followed inside the snapshot; a CNAME that leaves the account
// is returned in external for the caller to resolve. zone is nil when no
// pulled zone serves host.
// edge lists extra prefixes (the customer's BYOIP ranges) to treat as Cloudflare.
func FromSnapshot(snap *cfcli.Snapshot, host string, edge ...netip.Prefix) (zone *ZoneInfo, targets []Target, external []string, notes []string) {
	if snap == nil {
		return nil, nil, nil, nil
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	var z *cfcli.Zone
	for i := range snap.Zones {
		n := strings.ToLower(snap.Zones[i].Name)
		if (host == n || strings.HasSuffix(host, "."+n)) && (z == nil || len(n) > len(z.Name)) {
			z = &snap.Zones[i]
		}
	}
	if z == nil {
		return nil, nil, nil, []string{"No zone in the customer's pulled data serves " + host + "."}
	}
	pulled := snap.PulledAt
	zone = &ZoneInfo{Name: z.Name, Plan: z.Plan, AOP: z.AOP, PulledAt: &pulled}
	if z.Settings != nil {
		zone.SSL = z.Settings["ssl"]
		zone.AlwaysUseHTTPS = z.Settings["always_use_https"]
		zone.MinTLS = z.Settings["min_tls_version"]
	}
	if len(z.Settings) == 0 {
		notes = append(notes, "The customer's pull has no zone settings for "+z.Name+" — pull with settings to get its SSL/TLS mode and Authenticated Origin Pulls.")
	}

	seen := map[string]bool{}
	name := host
	via := ""
	for hop := 0; hop < 8; hop++ {
		recs := recordsFor(snap, name)
		if len(recs) == 0 {
			if hop == 0 {
				notes = append(notes, "No DNS record for "+host+" in the pulled zone "+z.Name+".")
			} else {
				external = append(external, name)
				notes = append(notes, host+" is a CNAME to "+name+", outside the pulled account — resolved via DNS.")
			}
			return zone, targets, external, notes
		}
		var cname string
		for _, r := range recs {
			switch r.Type {
			case "A", "AAAA":
				a, err := netip.ParseAddr(strings.TrimSpace(r.Content))
				if err != nil {
					continue
				}
				ip := a.String()
				if isPlaceholder(a) {
					notes = append(notes, r.Name+" points at "+ip+", a placeholder address (typical for Workers-only hostnames) — there is no origin to test.")
					continue
				}
				if probe.IsEdgeIP(ip, edge) || seen[ip] {
					continue
				}
				seen[ip] = true
				src := "DNS " + r.Type + " " + r.Name
				if r.Proxied {
					src += " (proxied)"
				} else {
					src += " (DNS only)"
				}
				if via != "" {
					src += " via " + via
				}
				targets = append(targets, Target{IP: ip, Source: src})
			case "CNAME":
				if cname == "" {
					cname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Content)), ".")
				}
			}
		}
		if cname == "" || len(targets) > 0 {
			return zone, targets, external, notes
		}
		if via == "" {
			via = "CNAME " + host
		}
		name = cname
	}
	notes = append(notes, "CNAME chain for "+host+" is too long to follow.")
	return zone, targets, external, notes
}

// recordsFor returns the records named exactly name, or the wildcard that
// covers it.
func recordsFor(snap *cfcli.Snapshot, name string) []cfcli.Record {
	var exact, wild []cfcli.Record
	parent := ""
	if i := strings.IndexByte(name, '.'); i >= 0 {
		parent = "*." + name[i+1:]
	}
	for _, z := range snap.Zones {
		for _, r := range z.Records {
			n := strings.TrimSuffix(strings.ToLower(r.Name), ".")
			switch {
			case n == name:
				exact = append(exact, r)
			case parent != "" && n == parent:
				wild = append(wild, r)
			}
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return wild
}

// isPlaceholder: the "originless" addresses used for Workers routes.
func isPlaceholder(a netip.Addr) bool {
	return a == netip.MustParseAddr("192.0.2.1") || a == netip.MustParseAddr("100::")
}
