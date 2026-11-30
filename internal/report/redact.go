package report

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// publicResolvers are well-known anycast resolvers. They identify nothing
// about a customer and readers expect to see them, so they are kept.
var publicResolvers = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true, "1.1.1.2": true, "1.0.0.2": true, "1.1.1.3": true, "1.0.0.3": true,
	"8.8.8.8": true, "8.8.4.4": true, "9.9.9.9": true, "149.112.112.112": true,
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true, "2620:fe::fe": true, "2620:fe::9": true,
}

// ipRedactor replaces every IP address that is not Cloudflare's (nor a
// public resolver, loopback or unspecified) with "origin-N", giving the same
// address the same placeholder everywhere in one report.
type ipRedactor struct {
	seen map[string]string
	n    int
}

func newIPRedactor() *ipRedactor { return &ipRedactor{seen: map[string]string{}} }

// Count is the number of distinct addresses replaced.
func (r *ipRedactor) Count() int { return r.n }

func (r *ipRedactor) keep(a netip.Addr) bool {
	a = a.Unmap()
	return probe.IsCloudflareIP(a.String()) || publicResolvers[a.String()] || a.IsLoopback() || a.IsUnspecified()
}

func (r *ipRedactor) placeholder(a netip.Addr) string {
	k := a.Unmap().String()
	if p, ok := r.seen[k]; ok {
		return p
	}
	r.n++
	p := fmt.Sprintf("origin-%d", r.n)
	r.seen[k] = p
	return p
}

func isIPRune(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Redact replaces IP addresses in s. It scans runs of hex digits, dots and
// colons and keeps only runs that parse as an address, so times (10:30:00),
// MAC addresses, fingerprints and version numbers are left alone. A dotted
// quad straight after "Name/" (Chrome/131.0.0.0) is a version, not an IP.
func (r *ipRedactor) Redact(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if !isIPRune(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isIPRune(s[j]) {
			j++
		}
		start, end := i, j
		// Trim sentence punctuation and a trailing ":" before a port-less colon.
		for end > start && (s[end-1] == '.' || s[end-1] == ':') {
			end--
		}
		if rep, ok := r.replace(s, start, end); ok {
			b.WriteString(s[last:start])
			b.WriteString(rep)
			last = end
		}
		i = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func (r *ipRedactor) replace(s string, start, end int) (string, bool) {
	cand := s[start:end]
	dots, colons := strings.Count(cand, "."), strings.Count(cand, ":")
	if colons < 2 && dots != 3 {
		return "", false
	}
	// A run glued to a preceding letter (v1.2.3.4) is not an address.
	if start > 0 && isAlnum(s[start-1]) {
		return "", false
	}
	if colons == 0 && start > 1 && s[start-1] == '/' && isAlnum(s[start-2]) {
		return "", false // Product/1.2.3.4 version string
	}
	if end < len(s) && isAlnum(s[end]) {
		return "", false
	}
	suffix := ""
	if colons == 1 && dots == 3 {
		// IPv4 with a port: "203.0.113.10:443".
		host, port, _ := strings.Cut(cand, ":")
		cand, suffix = host, ":"+port
	}
	a, err := netip.ParseAddr(cand)
	if err != nil || (suffix != "" && !a.Is4()) {
		return "", false
	}
	if r.keep(a) {
		return "", false
	}
	return r.placeholder(a) + suffix, true
}
