package probe

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// ---- fake DNS ----

// fakeDNS answers "server name TYPE" (or "server name TYPE +cd" for queries
// with CD set). Unknown questions to the resolver get an empty NOERROR;
// unknown questions to any other server time out.
type fakeDNS map[string]*dnsReply

func (f fakeDNS) query(_ context.Context, server, name, qtype string, o queryOpts) (*dnsReply, error) {
	key := server + " " + name + " " + qtype
	if o.CD {
		if r, ok := f[key+" +cd"]; ok {
			return r, nil
		}
	}
	if r, ok := f[key]; ok {
		return r, nil
	}
	if server == checkResolver {
		return &dnsReply{RCode: "NOERROR"}, nil
	}
	return nil, errors.New("i/o timeout")
}

func rrNS(owner string, hosts ...string) []dnsRR {
	var out []dnsRR
	for _, h := range hosts {
		out = append(out, dnsRR{Name: owner, Type: "NS", Data: h})
	}
	return out
}

func rrA(owner string, ips ...string) []dnsRR {
	var out []dnsRR
	for _, ip := range ips {
		out = append(out, dnsRR{Name: owner, Type: "A", Data: ip})
	}
	return out
}

func rrCAA(owner string, flags uint8, tag, value string) dnsRR {
	rd := append([]byte{flags, byte(len(tag))}, tag...)
	return dnsRR{Name: owner, Type: "CAA", RData: append(rd, value...)}
}

func rrDS(owner string, tag uint16, alg, dt uint8, digestHex string) dnsRR {
	d, _ := hex.DecodeString(digestHex)
	rd := binary.BigEndian.AppendUint16(nil, tag)
	return dnsRR{Name: owner, Type: "DS", TTL: 86400, RData: append(append(rd, alg, dt), d...)}
}

func noerror(answer ...dnsRR) *dnsReply { return &dnsReply{RCode: "NOERROR", Answer: answer} }

func findCheck(cs []DNSCheck, id string) *DNSCheck {
	for i := range cs {
		if cs[i].ID == id {
			return &cs[i]
		}
	}
	return nil
}

// ---- end-to-end gathering with a fake network ----

// A zone that moved off its old DNS host: the registry still delegates to the
// old host (one of whose servers now refuses), the DS from the old provider is
// still at the registry, and the zone's apex CAA only allows DigiCert. The
// hostname itself is on a Cloudflare partial setup.
func staleWorld() fakeDNS {
	return fakeDNS{
		"1.1.1.1 test NS +cd":                        noerror(rrNS("test", "a.nic.test")...),
		"1.1.1.1 a.nic.test A +cd":                   noerror(rrA("a.nic.test", "192.0.2.1")...),
		"192.0.2.1 shop.test NS":                     {RCode: "NOERROR", Authority: rrNS("shop.test", "ns2.oldhost.example", "NS1.oldhost.example.")},
		"192.0.2.1 shop.test DS":                     {RCode: "NOERROR", AA: true, Answer: []dnsRR{rrDS("shop.test", 2371, 13, 2, "32996839A6D808AFE3EB4A795A0E6A7A39A76FC52FF228B22B76F6D63826F2B9")}},
		"1.1.1.1 ns1.oldhost.example A +cd":          noerror(rrA("ns1.oldhost.example", "192.0.2.11")...),
		"1.1.1.1 ns2.oldhost.example A +cd":          noerror(rrA("ns2.oldhost.example", "192.0.2.12")...),
		"192.0.2.11 www.shop.test NS":                {RCode: "NOERROR", AA: true},
		"1.1.1.1 shop.test NS +cd":                   noerror(rrNS("shop.test", "ns1.oldhost.example", "ns2.oldhost.example")...),
		"192.0.2.11 shop.test NS":                    {RCode: "NOERROR", AA: true, Answer: rrNS("shop.test", "ns1.oldhost.example", "ns2.oldhost.example")},
		"192.0.2.12 shop.test NS":                    {RCode: "REFUSED"},
		"192.0.2.11 shop.test DNSKEY":                {RCode: "NOERROR", AA: true},
		"1.1.1.1 shop.test SOA":                      {RCode: "SERVFAIL", EDE: []string{"EDE 9 (DNSKEY Missing): no SEP matching the DS found for shop.test."}},
		"1.1.1.1 shop.test SOA +cd":                  noerror(dnsRR{Name: "shop.test", Type: "SOA", Data: "ns1.oldhost.example. hostmaster.shop.test. 1 2 3 4 5"}),
		"1.1.1.1 shop.test CAA":                      noerror(rrCAA("shop.test", 0, "issue", "digicert.com"), rrCAA("shop.test", 0, "iodef", "mailto:sec@shop.test")),
		"1.1.1.1 www.shop.test A +cd":                noerror(dnsRR{Name: "www.shop.test", Type: "CNAME", Data: "www.shop.test.cdn.cloudflare.net"}, rrA("www.shop.test.cdn.cloudflare.net", "104.16.1.1", "104.16.2.1")[0]),
		"1.1.1.1 www.shop.test.cdn.cloudflare.net A": noerror(),
	}
}

func TestRunDNSChecksStaleMove(t *testing.T) {
	zone, checks := runDNSChecks(context.Background(), staleWorld().query, "WWW.Shop.Test.", []string{"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"})
	if zone != "shop.test" {
		t.Fatalf("zone %q", zone)
	}
	want := map[string]string{
		"delegation": "bad", "lame": "bad", "dnssec": "bad", "dnssec-resolver": "bad", "caa": "bad", "partial": "ok",
	}
	for id, lvl := range want {
		c := findCheck(checks, id)
		if c == nil {
			t.Fatalf("missing check %s in %+v", id, checks)
		}
		if c.Level != lvl {
			t.Errorf("%s: level %s, want %s (%s)", id, c.Level, lvl, c.Title)
		}
	}
	if c := findCheck(checks, "delegation"); !strings.Contains(c.Title, "Pending") || !strings.Contains(c.Fix, "ada.ns.cloudflare.com and bob.ns.cloudflare.com") {
		t.Errorf("delegation: %+v", c)
	}
	if c := findCheck(checks, "lame"); !strings.Contains(strings.Join(c.Evidence, "\n"), "ns2.oldhost.example (192.0.2.12): REFUSED") {
		t.Errorf("lame evidence: %q", c.Evidence)
	}
	if c := findCheck(checks, "dnssec"); !strings.Contains(c.Title, "Stale DS") || !strings.Contains(c.Fix, "Remove the DS") || !strings.Contains(c.Fix, "24h0m0s") {
		t.Errorf("dnssec: %+v", c)
	}
	if c := findCheck(checks, "dnssec-resolver"); !strings.Contains(strings.Join(c.Evidence, " "), "DNSKEY Missing") {
		t.Errorf("resolver evidence: %q", c.Evidence)
	}
	caa := findCheck(checks, "caa")
	if !strings.Contains(caa.Title, "blocks Cloudflare's CAs") || !strings.Contains(caa.Title, "*.shop.test") || findCheck(checks, "caa-wildcard") != nil {
		t.Errorf("caa should be one merged check: %+v", caa)
	}
	if !strings.Contains(caa.Fix, `0 issue "pki.goog; cansignhttpexchanges=yes"`) {
		t.Errorf("caa fix: %s", caa.Fix)
	}
	if findCheck(checks, "ns-sync") != nil {
		t.Errorf("parent and zone NS agree, no ns-sync expected")
	}
}

func TestRunDNSChecksResolverFallback(t *testing.T) {
	// The TLD server can't be reached directly (outbound DNS filtered): the zone
	// is found through the resolver and DNSSEC is read with CD set.
	w := fakeDNS{
		"1.1.1.1 test NS +cd":      noerror(rrNS("test", "a.nic.test")...),
		"1.1.1.1 a.nic.test A +cd": noerror(rrA("a.nic.test", "192.0.2.1")...),
		"1.1.1.1 shop.test NS +cd": noerror(rrNS("shop.test", "kim.ns.cloudflare.com", "lee.ns.cloudflare.com")...),
		"1.1.1.1 shop.test SOA":    {RCode: "NOERROR", AD: false},
	}
	zone, checks := runDNSChecks(context.Background(), w.query, "shop.test", []string{"kim.ns.cloudflare.com", "lee.ns.cloudflare.com"})
	if zone != "shop.test" {
		t.Fatalf("zone %q", zone)
	}
	d := findCheck(checks, "delegation")
	if d == nil || d.Level != "info" || !strings.Contains(d.Title, "can't be queried directly") {
		t.Fatalf("delegation: %+v", d)
	}
	if findCheck(checks, "lame") != nil {
		t.Fatal("lame check needs direct queries")
	}
	if s := findCheck(checks, "dnssec"); s == nil || s.Level != "info" || !strings.Contains(s.Title, "unsigned") || !strings.Contains(s.Fix, "enable DNSSEC in Cloudflare") {
		t.Fatalf("dnssec: %+v", s)
	}
}

func TestRunDNSChecksNotDelegated(t *testing.T) {
	w := fakeDNS{
		"1.1.1.1 test NS +cd":       noerror(rrNS("test", "a.nic.test")...),
		"1.1.1.1 a.nic.test A +cd":  noerror(rrA("a.nic.test", "192.0.2.1")...),
		"192.0.2.1 expired.test NS": {RCode: "NXDOMAIN", AA: true},
	}
	zone, checks := runDNSChecks(context.Background(), w.query, "expired.test", nil)
	if zone != "test" {
		t.Fatalf("zone %q", zone)
	}
	e := findCheck(checks, "exists")
	if e == nil || e.Level != "bad" || !strings.Contains(e.Title, "isn't delegated") {
		t.Fatalf("exists: %+v", e)
	}
	if findCheck(checks, "dnssec") != nil || findCheck(checks, "delegation") != nil {
		t.Fatal("TLD-level checks should be skipped for an undelegated domain")
	}
}

// ---- DNSSEC verdicts ----

func TestDNSSECVerdicts(t *testing.T) {
	key, _ := parseDNSKEY(dnskeyRData(t, 257, 3, 13, rfc6605P256))
	zsk, _ := parseDNSKEY(dnskeyRData(t, 256, 3, 13, rfc6605P256))
	goodDigest, _ := hex.DecodeString("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17")
	good := dsRecord{KeyTag: 55648, Algorithm: 13, DigestType: 2, Digest: goodDigest}
	wrongDigest := dsRecord{KeyTag: 55648, Algorithm: 13, DigestType: 2, Digest: make([]byte, 32)}
	oldKey := dsRecord{KeyTag: 2371, Algorithm: 13, DigestType: 2, Digest: make([]byte, 32)}
	now := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	validSig := rrsigRecord{TypeCovered: typeDNSKEY, Inception: now.Add(-24 * time.Hour), Expiration: now.Add(24 * time.Hour)}
	expiredSig := rrsigRecord{TypeCovered: typeDNSKEY, Inception: now.Add(-72 * time.Hour), Expiration: now.Add(-time.Hour)}
	ad := resolverView{Server: "1.1.1.1", RCode: "NOERROR", AD: true}
	insecure := resolverView{Server: "1.1.1.1", RCode: "NOERROR"}
	broken := resolverView{Server: "1.1.1.1", RCode: "SERVFAIL", CDRCode: "NOERROR", EDE: []string{"EDE 9 (DNSKEY Missing)"}}

	cases := []struct {
		name          string
		f             dnssecFacts
		level, title  string
		resolverLevel string
		fix           string
	}{
		{"unsigned", dnssecFacts{View: insecure}, "info", "unsigned", "info", ""},
		{"signed and valid", dnssecFacts{DS: []dsRecord{good}, Keys: []dnskeyRecord{key, zsk}, KeySigs: []rrsigRecord{validSig}, View: ad}, "ok", "matches the zone's key", "ok", ""},
		{"valid plus a leftover DS", dnssecFacts{DS: []dsRecord{good, oldKey}, Keys: []dnskeyRecord{key}, View: ad}, "info", "matches the zone's key", "ok", ""},
		{"DNSKEY but no DS on Cloudflare", dnssecFacts{CloudflareNS: true, Keys: []dnskeyRecord{key, zsk}, View: insecure}, "warn", "DNSSEC enabled at Cloudflare but the DS record wasn't added at the registrar", "info",
			"(copy it from Cloudflare: DNS > Settings > DNSSEC): 55648 13 2 B4C8C1FE"},
		{"DNSKEY but no DS elsewhere", dnssecFacts{Keys: []dnskeyRecord{key}, View: insecure}, "warn", "no DS at the registrar", "info", "turn off signing"},
		{"stale DS: no DNSKEY", dnssecFacts{DS: []dsRecord{oldKey}, DSTTL: 3600, View: broken}, "bad", "Stale DS", "bad", "Remove the DS"},
		{"DS matches no key", dnssecFacts{CloudflareNS: true, DS: []dsRecord{oldKey}, Keys: []dnskeyRecord{key, zsk}, View: broken}, "bad", "doesn't match any DNSKEY", "bad", "Replace the DS at the registrar with: 55648 13 2 B4C8C1FE"},
		{"digest mismatch", dnssecFacts{DS: []dsRecord{wrongDigest}, Keys: []dnskeyRecord{key}, View: broken}, "bad", "doesn't match any DNSKEY", "bad", ""},
		{"DS points at a ZSK without SEP is still matched", dnssecFacts{DS: []dsRecord{{KeyTag: zsk.KeyTag(), Algorithm: 13, DigestType: 2, Digest: dsFor("example.net", zsk).Digest}}, Keys: []dnskeyRecord{zsk}, View: ad}, "ok", "matches", "ok", ""},
		{"expired signatures", dnssecFacts{DS: []dsRecord{good}, Keys: []dnskeyRecord{key}, KeySigs: []rrsigRecord{expiredSig}, View: broken}, "bad", "signature expired", "bad", "re-sign"},
		{"signed but resolver says insecure", dnssecFacts{DS: []dsRecord{good}, Keys: []dnskeyRecord{key}, View: insecure}, "ok", "matches", "warn", ""},
		{"lame servers, not DNSSEC", dnssecFacts{View: resolverView{Server: "1.1.1.1", RCode: "SERVFAIL", CDRCode: "SERVFAIL"}}, "info", "unsigned", "warn", ""},
		{"queries failed", dnssecFacts{DSErr: "timeout", KeysErr: "timeout", View: resolverView{Server: "1.1.1.1", Err: "timeout"}}, "warn", "not checked", "info", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.f.Zone, c.f.Parent = "example.net", "net"
			if c.f.DSFrom == "" {
				c.f.DSFrom = "a.gtld-servers.net"
			}
			out := dnssecChecks(c.f, now)
			m := findCheck(out, "dnssec")
			if m.Level != c.level || !strings.Contains(m.Title, c.title) {
				t.Fatalf("dnssec = %s %q, want %s ~%q\n%+v", m.Level, m.Title, c.level, c.title, m)
			}
			if c.fix != "" && !strings.Contains(m.Fix, c.fix) {
				t.Fatalf("fix %q lacks %q", m.Fix, c.fix)
			}
			if r := findCheck(out, "dnssec-resolver"); r == nil || r.Level != c.resolverLevel {
				t.Fatalf("resolver check = %+v, want %s", r, c.resolverLevel)
			}
		})
	}
}

// ---- delegation verdicts ----

func TestDelegationVerdicts(t *testing.T) {
	assigned := []string{"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"}
	ok := func(host string, ns ...string) nsProbe {
		return nsProbe{Host: host, Addr: "192.0.2.1", Status: "ok", NS: ns}
	}
	cases := []struct {
		name     string
		parent   []string
		servers  []nsProbe
		expected []string
		want     map[string]string // check id -> level
		title    string
	}{
		{"matches assigned pair", assigned, []nsProbe{ok("ada.ns.cloudflare.com", assigned...), ok("bob.ns.cloudflare.com", assigned...)}, assigned,
			map[string]string{"delegation": "ok", "lame": "ok"}, "match the Cloudflare-assigned pair"},
		{"old provider still at registrar", []string{"ns1.oldhost.example", "ns2.oldhost.example"}, []nsProbe{ok("ns1.oldhost.example", "ns1.oldhost.example", "ns2.oldhost.example")}, assigned,
			map[string]string{"delegation": "bad", "lame": "ok"}, "stays Pending"},
		{"another Cloudflare pair", []string{"cat.ns.cloudflare.com", "dan.ns.cloudflare.com"}, nil, assigned,
			map[string]string{"delegation": "bad"}, "Pending"},
		{"one assigned plus an extra", []string{"ada.ns.cloudflare.com", "ns1.oldhost.example"}, nil, assigned,
			map[string]string{"delegation": "warn"}, "partly match"},
		{"cloudflare, no customer data", assigned, nil, nil, map[string]string{"delegation": "ok"}, "Delegated to Cloudflare"},
		{"mixed providers", []string{"ada.ns.cloudflare.com", "ns1.oldhost.example"}, nil, nil, map[string]string{"delegation": "warn"}, "Mixed"},
		{"other provider", []string{"ns-1.awsdns-01.org"}, nil, nil, map[string]string{"delegation": "info"}, "Amazon Route 53"},
		{"registrar vs zone NS differ", assigned, []nsProbe{ok("ada.ns.cloudflare.com", "ada.ns.cloudflare.com", "cat.ns.cloudflare.com")}, assigned,
			map[string]string{"delegation": "ok", "ns-sync": "warn"}, "match"},
		{"lame: refused and not authoritative", assigned, []nsProbe{ok("ada.ns.cloudflare.com", assigned...),
			{Host: "bob.ns.cloudflare.com", Addr: "192.0.2.2", Status: "lame", Detail: "REFUSED: the server doesn't serve this zone"}}, assigned,
			map[string]string{"delegation": "ok", "lame": "bad"}, "match"},
		{"timeout only", assigned, []nsProbe{ok("ada.ns.cloudflare.com", assigned...), {Host: "bob.ns.cloudflare.com", Addr: "192.0.2.2", Status: "no-response", Detail: "i/o timeout"}}, nil,
			map[string]string{"lame": "warn"}, "Cloudflare"},
		{"unresolvable nameserver", assigned, []nsProbe{{Host: "bob.ns.cloudflare.com", Status: "unresolved", Detail: "nameserver host has no A/AAAA record"}}, nil,
			map[string]string{"lame": "bad"}, "Cloudflare"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := zoneFacts{Zone: "example.com", Parent: "com", ParentServer: "a.gtld-servers.net", ParentNS: normSet(c.parent), Direct: true}
			out := delegationChecks(f, c.servers, c.expected)
			for id, lvl := range c.want {
				got := findCheck(out, id)
				if got == nil || got.Level != lvl {
					t.Fatalf("%s = %+v, want %s (all: %+v)", id, got, lvl, out)
				}
			}
			if d := findCheck(out, "delegation"); d != nil && !strings.Contains(d.Title, c.title) {
				t.Fatalf("title %q lacks %q", d.Title, c.title)
			}
			if _, want := c.want["ns-sync"]; !want && findCheck(out, "ns-sync") != nil {
				t.Fatalf("unexpected ns-sync: %+v", findCheck(out, "ns-sync"))
			}
		})
	}
}

func TestIsCloudflareNS(t *testing.T) {
	for h, want := range map[string]bool{
		"ada.ns.cloudflare.com": true, "ADA.NS.CLOUDFLARE.COM.": true, "ns3.cloudflare.com": true, "ns12.cloudflare.com": true,
		"abc.foundationdns.net": true, "x.secondary.cloudflare.com": true, "ns.cloudflare.com": false, "nsx.cloudflare.com": false,
		"ns1.example.com": false, "ns1.cloudflare.com.evil.example": false, "cloudflare.com": false,
	} {
		if got := isCloudflareNS(h); got != want {
			t.Errorf("%s: %v, want %v", h, got, want)
		}
	}
}

// ---- CAA ----

func TestEvalCAA(t *testing.T) {
	rec := func(flags uint8, tag, value string) caaRecord { return caaRecord{Flags: flags, Tag: tag, Value: value} }
	all := []string{"Let's Encrypt", "Google Trust Services", "SSL.com"}
	cases := []struct {
		name      string
		recs      []caaRecord
		wildcard  bool
		permitted []string
		unrestr   bool
		params    bool
	}{
		{"no records", nil, false, all, true, false},
		{"iodef only", []caaRecord{rec(0, "iodef", "mailto:x@example.com")}, false, all, true, false},
		{"Cloudflare's auto-added set", []caaRecord{rec(0, "issue", "letsencrypt.org"), rec(0, "issue", "pki.goog; cansignhttpexchanges=yes"), rec(0, "issue", "ssl.com"), rec(0, "issue", "digicert.com")}, false, all, false, false},
		{"Let's Encrypt only", []caaRecord{rec(0, "issue", "LetsEncrypt.org.")}, false, []string{"Let's Encrypt"}, false, false},
		{"DigiCert only", []caaRecord{rec(0, "issue", "digicert.com")}, false, nil, false, false},
		{"issue ; forbids all", []caaRecord{rec(0, "issue", ";")}, false, nil, false, false},
		{"issuewild ignored for FQDN", []caaRecord{rec(0, "issuewild", ";"), rec(0, "issue", "pki.goog")}, false, []string{"Google Trust Services"}, false, false},
		{"only issuewild: FQDN unrestricted", []caaRecord{rec(0, "issuewild", "digicert.com")}, false, all, true, false},
		{"issuewild takes precedence for wildcard", []caaRecord{rec(0, "issue", "letsencrypt.org"), rec(0, "issuewild", "digicert.com")}, true, nil, false, false},
		{"wildcard falls back to issue", []caaRecord{rec(0, "issue", "ssl.com")}, true, []string{"SSL.com"}, false, false},
		{"critical unknown tag blocks everything", []caaRecord{rec(128, "tbs", "x"), rec(0, "issue", "letsencrypt.org")}, false, nil, false, false},
		{"critical known tag is fine", []caaRecord{rec(128, "issue", "letsencrypt.org")}, false, []string{"Let's Encrypt"}, false, false},
		{"accounturi restricts", []caaRecord{rec(0, "issue", "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1")}, false, []string{"Let's Encrypt"}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := evalCAA(c.recs, c.wildcard)
			if strings.Join(e.Permitted, ",") != strings.Join(c.permitted, ",") || e.Unrestricted != c.unrestr || (len(e.Params) > 0) != c.params {
				t.Fatalf("got %+v", e)
			}
		})
	}
}

func TestCAAClimbAndChecks(t *testing.T) {
	cases := []struct {
		name   string
		world  fakeDNS
		host   string
		zone   string
		levels map[string]string
		title  string
	}{
		{"nothing anywhere", fakeDNS{}, "www.example.com", "example.com", map[string]string{"caa": "ok"}, "no records"},
		{"apex permits Cloudflare", fakeDNS{"1.1.1.1 example.com CAA": noerror(rrCAA("example.com", 0, "issue", "letsencrypt.org"), rrCAA("example.com", 0, "issue", "pki.goog; cansignhttpexchanges=yes"), rrCAA("example.com", 0, "issue", "ssl.com"))},
			"www.example.com", "example.com", map[string]string{"caa": "ok"}, "permits Cloudflare's CAs"},
		{"wildcard blocked by issuewild", fakeDNS{"1.1.1.1 example.com CAA": noerror(rrCAA("example.com", 0, "issue", "letsencrypt.org"), rrCAA("example.com", 0, "issue", "pki.goog"), rrCAA("example.com", 0, "issue", "ssl.com"), rrCAA("example.com", 0, "issuewild", ";"))},
			"example.com", "example.com", map[string]string{"caa": "ok", "caa-wildcard": "bad"}, "permits"},
		{"host-level record shadows the apex", fakeDNS{
			"1.1.1.1 shop.example.com CAA": noerror(rrCAA("shop.example.com", 0, "issue", "sectigo.com")),
			"1.1.1.1 example.com CAA":      noerror(rrCAA("example.com", 0, "issue", "letsencrypt.org"))},
			"shop.example.com", "example.com", map[string]string{"caa": "bad", "caa-wildcard": "warn"}, "blocks Cloudflare's CAs"},
		{"CNAME target's CAA applies", fakeDNS{"1.1.1.1 www.example.com CAA": noerror(dnsRR{Name: "www.example.com", Type: "CNAME", Data: "app.saas.example"}, rrCAA("app.saas.example", 0, "issue", "digicert.com"))},
			"www.example.com", "example.com", map[string]string{"caa": "bad", "caa-wildcard": "ok"}, "via CNAME to app.saas.example"},
		{"lookup failure ends the climb", fakeDNS{"1.1.1.1 example.com CAA": {RCode: "SERVFAIL"}},
			"www.example.com", "example.com", map[string]string{"caa": "warn"}, "lookup failed at example.com (SERVFAIL)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ch := newDNSChecker(c.world.query)
			nameRel := ch.caaClimb(context.Background(), c.host)
			wildRel := nameRel
			if c.zone != c.host {
				wildRel = ch.caaClimb(context.Background(), c.zone)
			}
			out := caaChecks(c.host, c.zone, nameRel, wildRel)
			if len(out) != len(c.levels) {
				t.Fatalf("got %d checks, want %d: %+v", len(out), len(c.levels), out)
			}
			for id, lvl := range c.levels {
				got := findCheck(out, id)
				if got == nil || got.Level != lvl {
					t.Fatalf("%s = %+v, want %s", id, got, lvl)
				}
			}
			if !strings.Contains(out[0].Title+" | "+out[0].Detail, c.title) {
				t.Fatalf("title/detail %q / %q lacks %q", out[0].Title, out[0].Detail, c.title)
			}
		})
	}
}

// ---- partial setup ----

func TestPartialChecks(t *testing.T) {
	cases := []struct {
		name  string
		f     partialFacts
		level string // "" = no check
	}{
		{"not partial", partialFacts{Name: "www.example.com", Chain: []string{"example.netlify.app"}, RCode: "NOERROR", IPs: []string{"192.0.2.1"}}, ""},
		{"healthy", partialFacts{Name: "www.example.com", Chain: []string{"www.example.com.cdn.cloudflare.net"}, RCode: "NOERROR", IPs: []string{"104.16.1.1", "172.64.1.1"}}, "ok"},
		{"target gone", partialFacts{Name: "www.example.com", Chain: []string{"www.example.com.cdn.cloudflare.net"}, RCode: "NXDOMAIN"}, "bad"},
		{"not Cloudflare IPs", partialFacts{Name: "www.example.com", Chain: []string{"www.example.com.cdn.cloudflare.net"}, RCode: "NOERROR", IPs: []string{"192.0.2.1"}}, "warn"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := partialChecks(c.f, false)
			if c.level == "" {
				if len(out) != 0 {
					t.Fatalf("unexpected %+v", out)
				}
				return
			}
			if len(out) != 1 || out[0].Level != c.level {
				t.Fatalf("got %+v, want %s", out, c.level)
			}
		})
	}
	other := partialChecks(partialFacts{Name: "shop.example.com", Chain: []string{"www.example.com.cdn.cloudflare.net"}, RCode: "NOERROR", IPs: []string{"104.16.1.1"}}, false)
	if !strings.Contains(strings.Join(other[0].Evidence, " "), "is for hostname www.example.com") {
		t.Fatalf("evidence: %q", other[0].Evidence)
	}
}

func TestCNAMEChain(t *testing.T) {
	ans := []dnsRR{
		{Name: "b.example", Type: "CNAME", Data: "c.example."},
		{Name: "A.example", Type: "CNAME", Data: "b.example"},
		{Name: "c.example", Type: "A", Data: "192.0.2.1"},
	}
	if got := strings.Join(cnameChain("a.example", ans), ">"); got != "b.example>c.example" {
		t.Fatal(got)
	}
	loop := []dnsRR{{Name: "x", Type: "CNAME", Data: "y"}, {Name: "y", Type: "CNAME", Data: "x"}}
	if n := len(cnameChain("x", loop)); n != 16 {
		t.Fatalf("loop guard: %d", n)
	}
}
