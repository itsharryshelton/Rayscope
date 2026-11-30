package store

import (
	"fmt"
	"net/netip"
	"strings"
)

// cleanPrefixes normalises a customer's extra edge prefixes (BYOIP, Magic
// Transit, Spectrum): CIDRs or single IPs, comma/space/newline separated,
// masked to the network and de-duplicated. Anything invalid, or wider than
// /8 (IPv4) or /16 (IPv6), is an error rather than silently dropped, since a
// wrong prefix changes which IPs are treated as Cloudflare's edge.
func cleanPrefixes(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range cleanList(in, true) {
		var p netip.Prefix
		if strings.Contains(raw, "/") {
			pp, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("edge prefix %q is not a valid CIDR", raw)
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(strings.Trim(raw, "[]"))
			if err != nil {
				return nil, fmt.Errorf("edge prefix %q is not a valid CIDR or IP", raw)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			return nil, fmt.Errorf("edge prefix %s is too wide (at most /8 for IPv4, /16 for IPv6)", p)
		}
		if s := p.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}
