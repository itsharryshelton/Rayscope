package probe

import (
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
)

// EmbeddedCloudflareCIDRs is Cloudflare's published edge list
// (https://api.cloudflare.com/client/v4/ips, also www.cloudflare.com/ips-v4
// and /ips-v6) as of November 2026. It is the fallback when no fresher copy
// has been fetched (see internal/cfips).
var EmbeddedCloudflareCIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// EmbeddedChinaCIDRs is the Cloudflare China Network (JD Cloud) edge list
// (/client/v4/ips?networks=jdcloud, "jdcloud_cidrs") as of November 2026.
var EmbeddedChinaCIDRs = []string{
	"14.204.96.224/27", "27.36.126.224/27", "27.128.218.224/27", "36.154.11.224/27", "42.236.121.160/27",
	"58.144.236.160/27", "60.13.99.64/26", "101.69.205.224/27", "103.44.252.32/27", "106.225.240.96/27",
	"111.7.87.160/27", "111.124.70.32/27", "111.170.27.96/27", "112.49.47.96/27", "113.56.217.96/27",
	"114.67.161.32/27", "114.67.192.208/28", "116.163.41.64/26", "116.198.49.144/28", "116.198.165.16/28",
	"117.187.40.32/27", "117.187.185.32/27", "118.180.26.32/27", "119.0.67.32/27", "119.6.235.32/27",
	"119.188.204.32/27", "120.220.55.96/27", "120.226.37.160/27", "120.232.41.160/27", "121.17.125.32/27",
	"122.190.152.160/27", "122.226.163.224/27", "123.138.203.160/27", "124.166.232.32/27", "124.225.84.32/27",
	"124.236.72.32/27", "125.77.31.224/27", "150.138.153.192/26", "182.201.240.224/27", "183.131.87.224/27",
	"198.41.130.16/28", "218.30.73.160/27", "218.207.1.32/27", "220.185.189.128/25", "222.211.66.64/27",
	"223.85.111.224/27",
	"2400:cb00:164:0:1000::/68", "2403:1ec0:1200:ff98::/64", "2403:1ec0:1400:ff01::/64", "2403:1ec0:1400:ff05::/64",
	"2403:1ec0:1610:ff05::/64", "2408:8719:64:50:1000::/68", "2408:871a:8810:205:1000::/68", "2408:8720:806:102:1000::/68",
	"2408:8726:3000:fff4:1000::/68", "2408:8740:71fc:406:1000::/68", "2408:874f:8000:20:1000::/68", "2408:874f:b000:4:1000::/68",
	"2408:8752:600:6:1000::/68", "2408:8756:4cff:d002:1000::/68", "2408:8760:107:2:1000::/68", "2408:8766:5:3:1000::/68",
	"2408:876c:2c0:112:1000::/68", "2408:8773:fff:ffe1:1000::/68", "2409:8720:4001:2:1000::/68", "2409:8760:1e81:52:1000::/68",
	"2409:8c34:d00:6:1000::/68", "2409:8c3c:1400:5:1000::/68", "2409:8c44:1b00:d06:1000::/68", "2409:8c50:a00:2213:1000::/68",
	"2409:8c54:4010:1a:1000::/68", "2409:8c62:e10:a04:1000::/68", "2409:8c6a:3a11:2:1000::/68", "2409:8c6a:4c11:1101:1000::/68",
	"240e:b1:9801:20d:1000::/68", "240e:cf:8800:1b:1000::/68", "240e:f7:4d0f:601:1000::/68", "240e:f7:7c00:821:1000::/68",
	"240e:90d:1101:203:1000::/68", "240e:914:4005:1:1000::/68", "240e:935:a04:2b21:1000::/68", "240e:938:a05:22:1000::/68",
	"240e:938:a08:305:1000::/68", "240e:940:e009:14e:1000::/68", "240e:944:8:5:1000::/68", "240e:954:2000:20e:1000::/68",
	"240e:95d:c02:7:1000::/68", "240e:965:820:105:1000::/68", "240e:974:e200:2305:1000::/68", "240e:97c:4014:102:1000::/68",
}

var embeddedRanges = mustPrefixes(append(slices.Clone(EmbeddedCloudflareCIDRs), EmbeddedChinaCIDRs...)...)

// cfRanges holds the ranges in use when they differ from the embedded list.
// It is swapped atomically so IsCloudflareIP is safe while a refresh lands.
var cfRanges atomic.Pointer[[]netip.Prefix]

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func currentRanges() []netip.Prefix {
	if p := cfRanges.Load(); p != nil {
		return *p
	}
	return embeddedRanges
}

// SetCloudflareRanges replaces the Cloudflare edge ranges used by
// IsCloudflareIP (global + China Network). An empty list restores the
// embedded one.
func SetCloudflareRanges(ps []netip.Prefix) {
	if len(ps) == 0 {
		cfRanges.Store(nil)
		return
	}
	cp := slices.Clone(ps)
	cfRanges.Store(&cp)
}

// parseIP accepts "1.2.3.4", "[2606:4700::1]" and zone-suffixed addresses.
func parseIP(ip string) (netip.Addr, bool) {
	ip = strings.Trim(strings.TrimSpace(ip), "[]")
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		ip = ip[:i]
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// IsCloudflareIP reports whether ip is inside Cloudflare's published ranges.
func IsCloudflareIP(ip string) bool { return IsEdgeIP(ip, nil) }

// IsEdgeIP reports whether ip is Cloudflare's edge: inside Cloudflare's
// published ranges or one of extra (a customer's BYOIP / Magic Transit /
// Spectrum prefixes).
func IsEdgeIP(ip string, extra []netip.Prefix) bool {
	a, ok := parseIP(ip)
	if !ok {
		return false
	}
	for _, p := range currentRanges() {
		if p.Contains(a) {
			return true
		}
	}
	for _, p := range extra {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// CloudflareRanges returns the ranges currently in use as strings.
func CloudflareRanges() []string {
	rs := currentRanges()
	out := make([]string, len(rs))
	for i, p := range rs {
		out[i] = p.String()
	}
	return out
}

// ParsePrefixes parses CIDRs (a bare IP is taken as a single-address
// prefix), returning the valid ones masked to their network and the inputs
// that did not parse.
func ParsePrefixes(list []string) (out []netip.Prefix, bad []string) {
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				bad = append(bad, s)
				continue
			}
			out = append(out, p.Masked())
			continue
		}
		a, ok := parseIP(s)
		if !ok {
			bad = append(bad, s)
			continue
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, bad
}
