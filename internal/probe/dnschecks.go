package probe

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Cloudflare support checks that run alongside a DNS lookup when
// DNSSpec.Checks is set: delegation (registrar NS vs the zone's own NS vs the
// Cloudflare-assigned pair) and lame nameservers, the DNSSEC chain (DS at the
// parent vs DNSKEY at the zone, plus the validating-resolver view), CAA against
// Cloudflare's certificate authorities, and partial (CNAME) setup.
//
// Gathering (network) is kept apart from the verdicts (pure functions over the
// gathered facts) so the verdict logic is testable without the network.

// DNSCheck is one finding of the Cloudflare checks.
type DNSCheck struct {
	ID       string   `json:"id"`    // delegation | ns-sync | lame | exists | dnssec | dnssec-resolver | caa | caa-wildcard | partial | checks
	Level    string   `json:"level"` // ok | info | warn | bad
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

// checkResolver is the validating public resolver used for recursive queries.
const checkResolver = "1.1.1.1"

// maxNSProbes caps how many nameserver hosts are probed for lameness.
const maxNSProbes = 8

// CloudflareCA is a certificate authority Cloudflare issues edge certificates
// from, with the CAA value Cloudflare documents for it.
type CloudflareCA struct {
	Name   string `json:"name"`
	Domain string `json:"domain"` // CAA issuer-domain-name
	CAA    string `json:"caa"`    // value Cloudflare documents for the CAA record
}

// CloudflareCAs are the CAs behind Universal SSL, Advanced certificates, Total
// TLS and SSL for SaaS, per
// https://developers.cloudflare.com/ssl/reference/certificate-authorities/
// (checked November 2026). Sectigo (sectigo.com) is used only for backup
// certificates.
var CloudflareCAs = []CloudflareCA{
	{Name: "Let's Encrypt", Domain: "letsencrypt.org", CAA: "letsencrypt.org"},
	{Name: "Google Trust Services", Domain: "pki.goog", CAA: "pki.goog; cansignhttpexchanges=yes"},
	{Name: "SSL.com", Domain: "ssl.com", CAA: "ssl.com"},
}

const cloudflareBackupCA = "sectigo.com"

// cloudflareDNSSECAlg is the algorithm Cloudflare signs zones with: 13,
// ECDSA Curve P-256 with SHA-256 (developers.cloudflare.com/dns/dnssec/).
const cloudflareDNSSECAlg = 13

// ---- small helpers ----

func fqdn(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func parentName(d string) string {
	if i := strings.IndexByte(d, '.'); i >= 0 {
		return d[i+1:]
	}
	return ""
}

func labelCount(d string) int {
	if d == "" {
		return 0
	}
	return strings.Count(d, ".") + 1
}

// cloudflareNSSuffixes are Cloudflare's nameserver domains: the standard
// assigned pair, secondary DNS, and Foundation DNS advanced nameservers.
// Custom (vanity) nameservers on the customer's own domain can't be told apart.
var cloudflareNSSuffixes = []string{".ns.cloudflare.com", ".secondary.cloudflare.com", ".foundationdns.com", ".foundationdns.net", ".foundationdns.org"}

func isCloudflareNS(h string) bool {
	h = fqdn(h)
	for _, s := range cloudflareNSSuffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	// Cloudflare's own zones use ns3.cloudflare.com … ns7.cloudflare.com.
	if rest, ok := strings.CutSuffix(h, ".cloudflare.com"); ok && len(rest) > 2 && strings.HasPrefix(rest, "ns") {
		for _, r := range rest[2:] {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func allCloudflareNS(hs []string) bool {
	if len(hs) == 0 {
		return false
	}
	for _, h := range hs {
		if !isCloudflareNS(h) {
			return false
		}
	}
	return true
}

func anyCloudflareNS(hs []string) bool {
	for _, h := range hs {
		if isCloudflareNS(h) {
			return true
		}
	}
	return false
}

func normSet(hs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hs {
		if h = fqdn(h); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// setDiff returns the members of a not in b.
func setDiff(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	return len(setDiff(a, b)) == 0 && len(setDiff(b, a)) == 0
}

func joinOr(v []string, empty string) string {
	if len(v) == 0 {
		return empty
	}
	return strings.Join(v, ", ")
}

func rrsOf(rrs []dnsRR, typ, owner string) []dnsRR {
	var out []dnsRR
	for _, rr := range rrs {
		if rr.Type == typ && (owner == "" || fqdn(rr.Name) == owner) {
			out = append(out, rr)
		}
	}
	return out
}

func levelRank(l string) int {
	switch l {
	case "bad":
		return 3
	case "warn":
		return 2
	case "info":
		return 1
	}
	return 0
}

func worstLevel(levels ...string) string {
	w := "ok"
	for _, l := range levels {
		if levelRank(l) > levelRank(w) {
			w = l
		}
	}
	return w
}

// ---- gathering ----

type dnsChecker struct {
	q        queryFunc
	resolver string
	now      time.Time

	mu    sync.Mutex
	addrs map[string][]string
	caa   map[string]caaStep
}

func newDNSChecker(q queryFunc) *dnsChecker {
	return &dnsChecker{q: q, resolver: checkResolver, now: time.Now(), addrs: map[string][]string{}, caa: map[string]caaStep{}}
}

// recurse asks the validating resolver.
func (c *dnsChecker) recurse(ctx context.Context, name, qtype string, cd bool) (*dnsReply, error) {
	return c.q(ctx, c.resolver, name, qtype, queryOpts{RD: true, CD: cd, DO: true})
}

// addrsOf resolves a nameserver host to addresses (IPv4 first), with glue
// taken from a referral when present.
func (c *dnsChecker) addrsOf(ctx context.Context, host string, glue []dnsRR) []string {
	host = fqdn(host)
	c.mu.Lock()
	if a, ok := c.addrs[host]; ok {
		c.mu.Unlock()
		return a
	}
	c.mu.Unlock()
	var out []string
	for _, t := range []string{"A", "AAAA"} {
		for _, rr := range rrsOf(glue, t, host) {
			out = append(out, rr.Data)
		}
	}
	if len(out) == 0 {
		for _, t := range []string{"A", "AAAA"} {
			if r, err := c.recurse(ctx, host, t, true); err == nil {
				for _, rr := range r.Answer {
					if rr.Type == t {
						out = append(out, rr.Data)
					}
				}
			}
			if len(out) > 0 {
				break
			}
		}
	}
	c.mu.Lock()
	c.addrs[host] = out
	c.mu.Unlock()
	return out
}

// askServers sends the query to each nameserver host in turn until one
// answers, returning the reply and the server that gave it.
func (c *dnsChecker) askServers(ctx context.Context, hosts []string, glue []dnsRR, name, qtype string, o queryOpts) (*dnsReply, string, error) {
	var last error
	tried := 0
	for _, h := range hosts {
		if tried >= 4 {
			break
		}
		addrs := c.addrsOf(ctx, h, glue)
		if len(addrs) == 0 {
			continue
		}
		tried++ // one address per host: another host is the better second try
		r, err := c.q(ctx, addrs[0], name, qtype, o)
		if err == nil && r.RCode != "REFUSED" && r.RCode != "SERVFAIL" {
			return r, h, nil
		}
		if err == nil {
			err = fmt.Errorf("%s answered %s", h, r.RCode)
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("no address for nameservers %s", strings.Join(hosts, ", "))
	}
	return nil, "", last
}

// zoneFacts describes where name sits in the DNS tree.
type zoneFacts struct {
	Name         string
	Zone         string   // closest enclosing zone (apex)
	Parent       string   // the zone delegating Zone
	ParentServer string   // parent nameserver that answered
	ParentNS     []string // delegation NS published by the parent (registrar NS); nil when unknown
	Glue         []dnsRR
	Missing      string // a name a parent server said doesn't exist (NXDOMAIN)
	Direct       bool   // parent/authoritative servers could be queried directly
	ResolverNS   []string
	Err          string
}

// findZone walks down from the TLD asking each zone's own servers for the next
// label's NS, like an iterative resolver: a referral (or an authoritative NS
// RRset) marks a zone cut. That yields the zone, its parent and the delegation
// exactly as the parent publishes it, even when the child zone is lame or its
// DNSSEC is broken. If nameservers can't be reached directly (outbound DNS
// filtered), it falls back to asking the resolver with CD set.
func (c *dnsChecker) findZone(ctx context.Context, name string) zoneFacts {
	f := zoneFacts{Name: name}
	labels := strings.Split(name, ".")
	tld := labels[len(labels)-1]
	r, err := c.recurse(ctx, tld, "NS", true)
	if err != nil {
		f.Err = "resolver " + c.resolver + ": " + err.Error()
		return f
	}
	zone, zoneNS := tld, normSet(nsData(rrsOf(r.Answer, "NS", tld)))
	if len(zoneNS) == 0 {
		f.Err = "no NS for ." + tld
		return f
	}
	parent, parentServer := "", ""
	var delegation, glue []dnsRR
	f.Direct = true
	for i := len(labels) - 2; i >= 0; i-- {
		d := strings.Join(labels[i:], ".")
		rep, srv, err := c.askServers(ctx, zoneNS, glue, d, "NS", queryOpts{})
		if err != nil {
			if zone == tld {
				f.Direct = false // couldn't even reach the TLD servers: use the resolver
				return c.findZoneViaResolver(ctx, name)
			}
			break // the zone's own servers don't answer; keep what we have
		}
		ns := rrsOf(rep.Authority, "NS", d)
		if len(ns) == 0 {
			ns = rrsOf(rep.Answer, "NS", d)
		}
		if len(ns) > 0 {
			parent, parentServer = zone, srv
			delegation, glue = ns, rep.Additional
			zone, zoneNS = d, normSet(nsData(ns))
			continue
		}
		if rep.RCode == "NXDOMAIN" {
			f.Missing = d
			break
		}
	}
	f.Zone, f.Parent, f.ParentServer, f.Glue = zone, parent, parentServer, glue
	if parent != "" {
		f.ParentNS = normSet(nsData(delegation))
	}
	if r, err := c.recurse(ctx, zone, "NS", true); err == nil {
		f.ResolverNS = normSet(nsData(rrsOf(r.Answer, "NS", zone)))
	}
	return f
}

// findZoneViaResolver finds the zone by asking the resolver (CD set) for NS
// at each suffix of name. The parent's delegation isn't visible this way.
func (c *dnsChecker) findZoneViaResolver(ctx context.Context, name string) zoneFacts {
	f := zoneFacts{Name: name}
	for d := name; d != ""; d = parentName(d) {
		r, err := c.recurse(ctx, d, "NS", true)
		if err != nil {
			f.Err = "resolver " + c.resolver + ": " + err.Error()
			return f
		}
		if ns := normSet(nsData(rrsOf(r.Answer, "NS", d))); len(ns) > 0 {
			f.Zone, f.Parent, f.ResolverNS = d, parentName(d), ns
			return f
		}
		if d == name && r.RCode == "NXDOMAIN" {
			f.Missing = d
		}
	}
	f.Err = "no zone found for " + name
	return f
}

func nsData(rrs []dnsRR) []string {
	out := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, rr.Data)
	}
	return out
}

// nsProbe is one nameserver's answer for the zone.
type nsProbe struct {
	Host   string   `json:"host"`
	Addr   string   `json:"addr,omitempty"`
	Status string   `json:"status"` // ok | lame | unresolved | no-response
	Detail string   `json:"detail,omitempty"`
	NS     []string `json:"ns,omitempty"` // NS RRset this server serves for the zone
}

// probeServers asks every listed nameserver (parent delegation plus the
// zone's own NS RRset) for the zone's NS, without recursion: an authoritative
// server answers with AA set; anything else is a lame delegation.
func (c *dnsChecker) probeServers(ctx context.Context, f zoneFacts) []nsProbe {
	hosts := normSet(append(append([]string{}, f.ParentNS...), f.ResolverNS...))
	if len(hosts) > maxNSProbes {
		hosts = hosts[:maxNSProbes]
	}
	out := make([]nsProbe, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = c.probeServer(ctx, h, f.Zone, f.Glue)
		}()
	}
	wg.Wait()
	return out
}

func (c *dnsChecker) probeServer(ctx context.Context, host, zone string, glue []dnsRR) nsProbe {
	p := nsProbe{Host: host}
	addrs := c.addrsOf(ctx, host, glue)
	if len(addrs) == 0 {
		p.Status, p.Detail = "unresolved", "nameserver host has no A/AAAA record"
		return p
	}
	p.Addr = addrs[0]
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			p.Addr = a // prefer IPv4: IPv6 may not be routable from here
			break
		}
	}
	r, err := c.q(ctx, p.Addr, zone, "NS", queryOpts{})
	switch {
	case err != nil:
		p.Status, p.Detail = "no-response", err.Error()
	case r.RCode == "REFUSED":
		p.Status, p.Detail = "lame", "REFUSED: the server doesn't serve this zone"
	case r.RCode == "SERVFAIL":
		p.Status, p.Detail = "lame", "SERVFAIL: the server can't load the zone"
	case !r.AA:
		p.Status, p.Detail = "lame", r.RCode+" without the AA flag: not authoritative (referral or cached answer)"
	case r.RCode != "NOERROR":
		p.Status, p.Detail = "lame", "authoritative "+r.RCode+" for the zone apex"
	default:
		p.Status = "ok"
		p.NS = normSet(nsData(rrsOf(r.Answer, "NS", zone)))
	}
	return p
}

// resolverView is what a validating resolver says about the zone.
type resolverView struct {
	Server  string
	RCode   string
	AD      bool
	EDE     []string
	CDRCode string // with CD set; asked only when RCode is SERVFAIL
	Err     string
}

// dnssecFacts is everything the DNSSEC verdict needs.
type dnssecFacts struct {
	Zone, Parent string
	CloudflareNS bool
	DS           []dsRecord
	DSTTL        uint32
	DSFrom       string
	DSErr        string
	Keys         []dnskeyRecord
	KeysFrom     string
	KeysErr      string
	KeySigs      []rrsigRecord
	View         resolverView
}

func (c *dnsChecker) dnssec(ctx context.Context, f zoneFacts, servers []nsProbe) dnssecFacts {
	s := dnssecFacts{Zone: f.Zone, Parent: f.Parent}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { // DS at the parent
		defer wg.Done()
		var r *dnsReply
		var err error
		if f.Direct && f.Parent != "" && f.ParentServer != "" {
			r, s.DSFrom, err = c.askServers(ctx, []string{f.ParentServer}, nil, f.Zone, "DS", queryOpts{DO: true})
		}
		if r == nil {
			r, err = c.recurse(ctx, f.Zone, "DS", true)
			s.DSFrom = c.resolver + " (CD)"
		}
		if err != nil {
			s.DSErr = err.Error()
			return
		}
		for _, rr := range rrsOf(r.Answer, "DS", f.Zone) {
			if d, err := parseDS(rr.RData); err == nil {
				s.DS = append(s.DS, d)
				s.DSTTL = rr.TTL
			}
		}
	}()
	go func() { // DNSKEY at the zone's authoritative servers
		defer wg.Done()
		var ok []string
		for _, p := range servers {
			if p.Status == "ok" {
				ok = append(ok, p.Host)
			}
		}
		var r *dnsReply
		var err error
		if len(ok) > 0 {
			r, s.KeysFrom, err = c.askServers(ctx, ok, f.Glue, f.Zone, "DNSKEY", queryOpts{DO: true})
		}
		if r == nil {
			r, err = c.recurse(ctx, f.Zone, "DNSKEY", true)
			s.KeysFrom = c.resolver + " (CD)"
		}
		if err != nil {
			s.KeysErr = err.Error()
			return
		}
		for _, rr := range rrsOf(r.Answer, "DNSKEY", f.Zone) {
			if k, err := parseDNSKEY(rr.RData); err == nil {
				s.Keys = append(s.Keys, k)
			}
		}
		for _, rr := range rrsOf(r.Answer, "RRSIG", f.Zone) {
			if sig, err := parseRRSIG(rr.RData); err == nil && sig.TypeCovered == typeDNSKEY {
				s.KeySigs = append(s.KeySigs, sig)
			}
		}
	}()
	go func() { // what a validating resolver makes of it
		defer wg.Done()
		s.View.Server = c.resolver
		r, err := c.recurse(ctx, f.Zone, "SOA", false)
		if err != nil {
			s.View.Err = err.Error()
			return
		}
		s.View.RCode, s.View.AD, s.View.EDE = r.RCode, r.AD, r.EDE
		if r.RCode == "SERVFAIL" {
			if r2, err := c.recurse(ctx, f.Zone, "SOA", true); err == nil {
				s.View.CDRCode = r2.RCode
			}
		}
	}()
	wg.Wait()
	return s
}

// ---- orchestration ----

// runDNSChecks gathers the facts for name and returns the zone and checks.
// expected is the Cloudflare-assigned nameserver pair, when known.
func runDNSChecks(ctx context.Context, q queryFunc, name string, expected []string) (string, []DNSCheck) {
	c := newDNSChecker(q)
	name = fqdn(name)
	var (
		zf      zoneFacts
		servers []nsProbe
		sec     dnssecFacts
		pf      partialFacts
		nameCAA caaRelevance
		wg      sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		zf = c.findZone(ctx, name)
		if zf.Zone == "" || !zoneChecksApply(zf) {
			return
		}
		if zf.Direct {
			servers = c.probeServers(ctx, zf)
		}
		sec = c.dnssec(ctx, zf, servers)
	}()
	go func() { defer wg.Done(); nameCAA = c.caaClimb(ctx, name) }()
	go func() { defer wg.Done(); pf = c.partial(ctx, name) }()
	wg.Wait()

	var out []DNSCheck
	if zf.Err != "" && zf.Zone == "" {
		out = append(out, DNSCheck{ID: "checks", Level: "warn", Title: "Zone checks skipped: " + zf.Err})
	}
	if e := existsCheck(zf); e != nil {
		out = append(out, *e)
	}
	zoneNS := zf.ParentNS
	if len(zoneNS) == 0 {
		zoneNS = zf.ResolverNS
	}
	if zf.Zone != "" && zoneChecksApply(zf) {
		out = append(out, delegationChecks(zf, servers, expected)...)
		sec.CloudflareNS = allCloudflareNS(zoneNS)
		out = append(out, dnssecChecks(sec, c.now)...)
	}
	wildZone := zf.Zone
	if wildZone == "" || !zoneChecksApply(zf) {
		wildZone = name
	}
	wildCAA := nameCAA
	if wildZone != name {
		wildCAA = c.caaClimb(ctx, wildZone)
	}
	out = append(out, caaChecks(name, wildZone, nameCAA, wildCAA)...)
	out = append(out, partialChecks(pf, allCloudflareNS(zoneNS))...)
	return zf.Zone, out
}

// dnsChecksTimeout bounds the checks; they need more round trips than a lookup.
const dnsChecksTimeout = 25 * time.Second

// startDNSChecks runs the checks in the background when spec.Checks is set;
// the returned func waits for them and stores the outcome in res.
func startDNSChecks(ctx context.Context, spec DNSSpec, res *DNSResult) func() {
	if !spec.Checks {
		return func() {}
	}
	done := make(chan struct{})
	var zone string
	var checks []DNSCheck
	go func() {
		defer close(done)
		cctx, cancel := context.WithTimeout(ctx, max(dnsChecksTimeout, time.Duration(spec.TimeoutMs)*time.Millisecond))
		defer cancel()
		zone, checks = runDNSChecks(cctx, wireQuery, spec.Name, spec.ExpectedNS)
	}()
	return func() {
		<-done
		res.Zone, res.Checks = zone, checks
	}
}

// zoneChecksApply is false when the name's own domain isn't delegated and the
// only zone found is a TLD, whose DNSSEC and delegation aren't the question.
func zoneChecksApply(f zoneFacts) bool {
	return !(labelCount(f.Zone) == 1 && f.Name != f.Zone)
}

// NormaliseDNSName lower-cases a hostname and strips a URL scheme, port, path
// and trailing dot, as LookupDNS does.
func NormaliseDNSName(n string) string { return normaliseName(n) }
