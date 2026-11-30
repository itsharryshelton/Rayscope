package probe

import (
	"fmt"
	"strings"
	"time"
)

// Verdicts for the delegation, lame-nameserver and DNSSEC checks: pure
// functions over the facts dnschecks.go gathers.

// ---- verdicts: delegation ----

func delegationChecks(f zoneFacts, servers []nsProbe, expected []string) []DNSCheck {
	var out []DNSCheck
	expected = normSet(expected)
	parentLabel := "." + f.Parent
	if f.Parent == "" {
		parentLabel = "the parent zone"
	}
	if !f.Direct {
		c := DNSCheck{ID: "delegation", Level: "info", Title: "Delegation not checked: nameservers can't be queried directly from here",
			Detail:   "Direct DNS queries to the TLD's nameservers got no answer (outbound UDP/TCP 53 may be filtered), so the registrar's NS set and lame nameservers weren't checked. NS below is what " + checkResolver + " returns.",
			Evidence: []string{"NS via " + checkResolver + ": " + joinOr(f.ResolverNS, "none")}}
		if len(expected) > 0 && len(f.ResolverNS) > 0 && !sameSet(f.ResolverNS, expected) {
			c.Level = "warn"
			c.Title = "Nameservers don't match the Cloudflare-assigned ones (resolver view)"
			c.Fix = "At the registrar, set the nameservers to " + strings.Join(expected, " and ") + "."
			c.Evidence = append(c.Evidence, "Cloudflare-assigned: "+strings.Join(expected, ", "))
		}
		return append(out, c)
	}
	parent := f.ParentNS
	ev := []string{"Registrar (" + parentLabel + " delegation, from " + f.ParentServer + "): " + joinOr(parent, "none")}
	if len(expected) > 0 {
		ev = append(ev, "Cloudflare-assigned: "+strings.Join(expected, ", "))
	}
	switch {
	case len(parent) == 0:
		// handled by the exists check
	case len(expected) > 0 && sameSet(parent, expected):
		out = append(out, DNSCheck{ID: "delegation", Level: "ok", Title: "Registrar nameservers match the Cloudflare-assigned pair", Evidence: ev})
	case len(expected) > 0 && len(setDiff(expected, parent)) == len(expected):
		c := DNSCheck{ID: "delegation", Level: "bad", Title: "Registrar nameservers don't match the Cloudflare-assigned ones — the zone stays Pending (or becomes Moved)",
			Detail: fmt.Sprintf("%s delegates %s to %s, but Cloudflare assigned %s. Cloudflare only activates (and keeps active) a full-setup zone while the registrar lists its assigned nameservers.",
				parentLabel, f.Zone, strings.Join(parent, ", "), strings.Join(expected, ", ")),
			Fix:      "At the registrar, replace the nameservers with " + strings.Join(expected, " and ") + " exactly, then re-check nameservers in the Cloudflare dashboard.",
			Evidence: ev}
		if allCloudflareNS(parent) {
			c.Detail += " The registrar points at a different Cloudflare nameserver pair — typically from an earlier copy of the zone or another account; each zone's pair is specific to it."
		}
		out = append(out, c)
	case len(expected) > 0:
		missing, extra := setDiff(expected, parent), setDiff(parent, expected)
		c := DNSCheck{ID: "delegation", Level: "warn", Title: "Registrar nameservers only partly match the Cloudflare-assigned ones",
			Detail: fmt.Sprintf("Missing at the registrar: %s. Extra at the registrar: %s. Resolvers pick a nameserver at random, so non-Cloudflare entries give inconsistent answers, and Cloudflare may not activate the zone.",
				joinOr(missing, "none"), joinOr(extra, "none")),
			Fix:      "At the registrar, list exactly " + strings.Join(expected, " and ") + " (unless this is a deliberate multi-provider setup).",
			Evidence: ev}
		out = append(out, c)
	case allCloudflareNS(parent):
		out = append(out, DNSCheck{ID: "delegation", Level: "ok", Title: "Delegated to Cloudflare nameservers: " + strings.Join(parent, ", "),
			Detail: "Full setup. Pull the customer (Customers view) to compare against the pair Cloudflare assigned to this zone.", Evidence: ev})
	case anyCloudflareNS(parent):
		out = append(out, DNSCheck{ID: "delegation", Level: "warn", Title: "Mixed delegation: Cloudflare and non-Cloudflare nameservers",
			Detail:   "Resolvers pick any listed nameserver, so answers depend on which one they ask. A full Cloudflare setup lists only the two assigned Cloudflare nameservers.",
			Fix:      "List only one provider's nameservers at the registrar (unless this is a deliberate multi-provider setup with synced records).",
			Evidence: ev})
	default:
		prov := ""
		for _, h := range parent {
			if p := matchProvider(h, nsProviders); p != "" {
				prov = p + ": "
				break
			}
		}
		out = append(out, DNSCheck{ID: "delegation", Level: "info", Title: "Delegated to " + prov + strings.Join(parent, ", "),
			Detail: "Not Cloudflare nameservers (unless these are Cloudflare custom nameservers on your own domain): a full Cloudflare setup isn't active for this zone, though a partial (CNAME) setup may still proxy individual hostnames.", Evidence: ev})
	}

	// The zone's own NS RRset (from the first authoritative server) vs the parent.
	var child []string
	for _, p := range servers {
		if p.Status == "ok" && len(p.NS) > 0 {
			child = p.NS
			break
		}
	}
	if len(parent) > 0 && len(child) > 0 && !sameSet(parent, child) {
		c := DNSCheck{ID: "ns-sync", Level: "warn", Title: "The registrar's NS set differs from the zone's own NS records",
			Detail: fmt.Sprintf("Only at the registrar: %s. Only in the zone: %s. Resolvers that trust the zone's NS RRset will use a different set from those following the referral.",
				joinOr(setDiff(parent, child), "none"), joinOr(setDiff(child, parent), "none")),
			Fix:      "Make the registrar's nameservers match the zone's NS records.",
			Evidence: []string{"Registrar: " + strings.Join(parent, ", "), "Zone NS RRset: " + strings.Join(child, ", ")}}
		if allCloudflareNS(child) {
			c.Fix = "Set the registrar's nameservers to the zone's Cloudflare pair: " + strings.Join(child, ", ") + "."
		}
		out = append(out, c)
	}

	// Lame delegation.
	if len(servers) > 0 {
		var ev []string
		level, bad := "ok", 0
		for _, p := range servers {
			line := p.Host
			if p.Addr != "" {
				line += " (" + p.Addr + ")"
			}
			switch p.Status {
			case "ok":
				line += ": authoritative"
			case "no-response":
				level = worstLevel(level, "warn")
				line += ": no response from here (" + p.Detail + ")"
				bad++
			default:
				level = worstLevel(level, "bad")
				line += ": " + p.Detail
				bad++
			}
			ev = append(ev, line)
		}
		c := DNSCheck{ID: "lame", Level: level, Evidence: ev}
		switch level {
		case "ok":
			c.Title = fmt.Sprintf("All %d nameservers answer authoritatively", len(servers))
			if len(servers) == 2 {
				c.Title = "Both nameservers answer authoritatively"
			}
		case "warn":
			c.Title = fmt.Sprintf("%d of %d nameservers didn't respond from here", bad, len(servers))
			c.Detail = "A timeout from one network isn't proof of a fault, but resolvers that pick an unresponsive nameserver retry slowly or fail."
		default:
			c.Title = fmt.Sprintf("Lame delegation: %d of %d nameservers don't answer authoritatively", bad, len(servers))
			c.Detail = "A listed nameserver that refuses, fails or isn't authoritative for the zone makes some resolutions fail (SERVFAIL) or slow. Common after moving DNS: the old provider deleted the zone but is still listed."
			c.Fix = "Remove the lame nameservers from the registrar (and from the zone's NS records), or recreate the zone on them."
		}
		out = append(out, c)
	}
	return out
}

// existsCheck reports a name the parent says doesn't exist.
func existsCheck(f zoneFacts) *DNSCheck {
	if f.Missing == "" {
		return nil
	}
	c := &DNSCheck{ID: "exists", Level: "warn", Title: f.Missing + " doesn't exist (NXDOMAIN)",
		Detail: fmt.Sprintf("The nameservers for %s return NXDOMAIN for %s.", orRoot(f.Zone), f.Missing)}
	if parentName(f.Missing) == f.Zone && labelCount(f.Zone) == 1 {
		c.Level = "bad"
		c.Title = f.Missing + " isn't delegated: ." + f.Zone + " says it doesn't exist"
		c.Detail = "The ." + f.Zone + " registry has no delegation for " + f.Missing + ": the domain isn't registered, has expired, or is on hold (clientHold/serverHold). Nothing under it resolves."
		c.Fix = "Check the domain's status with the registrar (WHOIS/RDAP): renew it or lift the hold, and make sure nameservers are set."
	}
	return c
}

func orRoot(z string) string {
	if z == "" {
		return "the root"
	}
	return z
}

// ---- verdicts: DNSSEC ----

// dsMatch is how one DS record relates to the zone's keys.
type dsMatch struct {
	DS     dsRecord
	Key    *dnskeyRecord
	Status string // match | digest-mismatch | no-key | unsupported-digest
}

func matchDS(zone string, ds []dsRecord, keys []dnskeyRecord) []dsMatch {
	out := make([]dsMatch, 0, len(ds))
	for _, d := range ds {
		m := dsMatch{DS: d, Status: "no-key"}
		for i := range keys {
			k := keys[i]
			if !k.ZoneKey() || k.Algorithm != d.Algorithm || k.KeyTag() != d.KeyTag {
				continue
			}
			got, err := dsDigest(zone, k.RData, d.DigestType)
			switch {
			case err != nil:
				m.Status, m.Key = "unsupported-digest", &k
			case string(got) == string(d.Digest):
				m.Status, m.Key = "match", &k
			default:
				if m.Status != "match" {
					m.Status, m.Key = "digest-mismatch", &k
				}
			}
			if m.Status == "match" {
				break
			}
		}
		out = append(out, m)
	}
	return out
}

// expectedDS lists the DS records (SHA-256) a registrar should hold: one per
// KSK (SEP flag), or per zone key when no key has the SEP flag.
func expectedDS(zone string, keys []dnskeyRecord) []string {
	var ksk []dnskeyRecord
	for _, k := range keys {
		if k.ZoneKey() && k.SEP() {
			ksk = append(ksk, k)
		}
	}
	if len(ksk) == 0 {
		for _, k := range keys {
			if k.ZoneKey() {
				ksk = append(ksk, k)
			}
		}
	}
	var out []string
	for _, k := range ksk {
		out = append(out, dsFor(zone, k).String())
	}
	return out
}

func keyAlgs(keys []dnskeyRecord) string {
	seen := map[uint8]bool{}
	var parts []string
	for _, k := range keys {
		if !seen[k.Algorithm] {
			seen[k.Algorithm] = true
			p := fmt.Sprintf("%d (%s)", k.Algorithm, algName(k.Algorithm))
			if k.Algorithm == cloudflareDNSSECAlg {
				p += ", what Cloudflare signs with"
			}
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "; ")
}

func dnssecChecks(f dnssecFacts, now time.Time) []DNSCheck {
	parent := "." + f.Parent
	if f.Parent == "" {
		parent = "the parent zone"
	}
	ev := []string{}
	for _, d := range f.DS {
		ev = append(ev, fmt.Sprintf("DS at %s (%s): %s — %s, %s", parent, f.DSFrom, d.String(), algName(d.Algorithm), digestName(d.DigestType)))
	}
	if f.DSErr != "" {
		ev = append(ev, "DS query failed: "+f.DSErr)
	} else if len(f.DS) == 0 {
		ev = append(ev, "DS at "+parent+" ("+f.DSFrom+"): none")
	}
	for _, k := range f.Keys {
		ev = append(ev, fmt.Sprintf("DNSKEY at %s (%s): %s", f.Zone, f.KeysFrom, k.String()))
	}
	if f.KeysErr != "" {
		ev = append(ev, "DNSKEY query failed: "+f.KeysErr)
	} else if len(f.Keys) == 0 {
		ev = append(ev, "DNSKEY at "+f.Zone+" ("+f.KeysFrom+"): none")
	}
	matches := matchDS(f.Zone, f.DS, f.Keys)
	nMatch := 0
	for _, m := range matches {
		switch m.Status {
		case "match", "unsupported-digest":
			nMatch++
		}
		if m.Status != "match" {
			ev = append(ev, fmt.Sprintf("DS %d/%d: %s", m.DS.KeyTag, m.DS.Algorithm, map[string]string{
				"no-key": "no DNSKEY with this key tag and algorithm", "digest-mismatch": "key tag matches but the digest doesn't",
				"unsupported-digest": "digest type can't be verified here"}[m.Status]))
		}
	}
	want := expectedDS(f.Zone, f.Keys)
	for _, w := range want {
		ev = append(ev, "DS the registrar should have (SHA-256): "+f.Zone+". IN DS "+w)
	}
	var out []DNSCheck
	main := DNSCheck{ID: "dnssec", Evidence: ev}
	switch {
	case f.DSErr != "" && f.KeysErr != "":
		main.Level, main.Title = "warn", "DNSSEC not checked: DS and DNSKEY queries failed"
	case len(f.DS) == 0 && len(f.Keys) == 0:
		main.Level, main.Title = "info", "DNSSEC: unsigned (no DS at the registrar, no DNSKEY)"
		main.Detail = "Resolvers treat the zone as insecure, which works but isn't protected against spoofing."
		if f.CloudflareNS {
			main.Fix = "Optional: enable DNSSEC in Cloudflare (DNS > Settings), then add the DS record it shows at the registrar."
		}
	case len(f.DS) == 0:
		main.Level = "warn"
		main.Title = "DNSKEY published but no DS at the registrar — DNSSEC isn't active"
		if f.CloudflareNS {
			main.Title = "DNSSEC enabled at Cloudflare but the DS record wasn't added at the registrar"
		}
		main.Detail = fmt.Sprintf("The zone publishes DNSKEY (algorithm %s) but %s has no DS, so validation never starts and the zone is treated as unsigned.", keyAlgs(f.Keys), parent)
		if f.CloudflareNS {
			main.Detail += " Cloudflare shows DNSSEC as Pending until the DS appears."
		}
		main.Fix = "Add the DS record at the registrar" + when(f.CloudflareNS, " (copy it from Cloudflare: DNS > Settings > DNSSEC)") + ": " + joinOr(want, "see the DNS provider")
		if !f.CloudflareNS {
			main.Fix += ". Or, if DNSSEC isn't wanted, turn off signing at the DNS provider."
		}
	case len(f.Keys) == 0 && f.KeysErr == "":
		main.Level = "bad"
		main.Title = "Stale DS at the registrar: the zone isn't signed — validating resolvers return SERVFAIL"
		main.Detail = fmt.Sprintf("%s publishes DS %s, but the zone's nameservers return no DNSKEY. Every validating resolver (1.1.1.1, 8.8.8.8, most ISPs) fails the whole zone. Common after moving DNS to or from Cloudflare with DNSSEC still registered for the old provider.",
			parent, dsTags(f.DS))
		main.Fix = "Remove the DS record at the registrar — or enable DNSSEC at the current DNS provider" + when(f.CloudflareNS, " (Cloudflare: DNS > Settings)") + " and replace the DS with the new one." + dsTTLNote(f.DSTTL)
	case len(f.Keys) == 0:
		main.Level, main.Title = "warn", "DS present at the registrar; DNSKEY couldn't be read"
	case nMatch == 0:
		main.Level = "bad"
		main.Title = "DS at the registrar doesn't match any DNSKEY — validating resolvers return SERVFAIL"
		main.Detail = fmt.Sprintf("%s publishes DS %s, but the zone's keys are %s. The chain of trust is broken, so validating resolvers fail the whole zone. Typical after moving DNS to/from Cloudflare, or re-enabling DNSSEC, which generates new keys.",
			parent, dsTags(f.DS), keyTags(f.Keys))
		main.Fix = "Replace the DS at the registrar with: " + joinOr(want, "the DS the DNS provider shows") + dsTTLNote(f.DSTTL)
	default:
		main.Level = "ok"
		main.Title = "DNSSEC signed: DS at the registrar matches the zone's key"
		main.Detail = "Algorithm " + keyAlgs(f.Keys) + "."
		if nMatch < len(matches) {
			main.Level = "info"
			main.Detail += fmt.Sprintf(" %d other DS record(s) at %s match no key — harmless while one matches, but worth removing.", len(matches)-nMatch, parent)
		}
	}
	for _, s := range f.KeySigs {
		switch {
		case now.After(s.Expiration):
			main.Level = "bad"
			main.Title = "DNSKEY signature expired " + s.Expiration.Format("2006-01-02 15:04 MST") + " — validating resolvers return SERVFAIL"
			main.Fix = "The DNS provider stopped re-signing the zone: re-sign it, or remove the DS at the registrar to turn DNSSEC off."
		case now.Before(s.Inception):
			main.Level = worstLevel(main.Level, "warn")
			main.Evidence = append(main.Evidence, "DNSKEY RRSIG not valid until "+s.Inception.Format(time.RFC3339)+" (clock skew?)")
		}
	}
	out = append(out, main)
	if v := resolverCheck(f); v != nil {
		out = append(out, *v)
	}
	return out
}

func dsTags(ds []dsRecord) string {
	var p []string
	for _, d := range ds {
		p = append(p, fmt.Sprintf("%d (alg %d)", d.KeyTag, d.Algorithm))
	}
	return strings.Join(p, ", ")
}

func keyTags(keys []dnskeyRecord) string {
	var p []string
	for _, k := range keys {
		p = append(p, fmt.Sprintf("%s %d (alg %d)", k.role(), k.KeyTag(), k.Algorithm))
	}
	return strings.Join(p, ", ")
}

func dsTTLNote(ttl uint32) string {
	if ttl == 0 {
		return ""
	}
	return fmt.Sprintf(" Resolvers may keep the old DS cached for up to its TTL (%s) after the change.", time.Duration(ttl)*time.Second)
}

// resolverCheck reports the validating resolver's view.
func resolverCheck(f dnssecFacts) *DNSCheck {
	v := f.View
	if v.Server == "" {
		return nil
	}
	c := &DNSCheck{ID: "dnssec-resolver"}
	ev := []string{fmt.Sprintf("%s SOA %s: %s, AD=%v", v.Server, f.Zone, orDash(v.RCode), v.AD)}
	if v.CDRCode != "" {
		ev = append(ev, fmt.Sprintf("%s SOA %s with CD (checking disabled): %s", v.Server, f.Zone, v.CDRCode))
	}
	ev = append(ev, v.EDE...)
	c.Evidence = ev
	signed := len(f.DS) > 0
	switch {
	case v.Err != "":
		c.Level, c.Title = "info", v.Server+" couldn't be queried: "+v.Err
	case v.RCode == "SERVFAIL" && v.CDRCode != "" && v.CDRCode != "SERVFAIL":
		c.Level = "bad"
		c.Title = v.Server + " returns SERVFAIL, but answers with checking disabled — DNSSEC validation fails (broken chain)"
		c.Detail = "Users of validating resolvers can't resolve anything in " + f.Zone + "."
		c.Fix = "Fix the DS/DNSKEY mismatch above (update or remove the DS at the registrar)."
	case v.RCode == "SERVFAIL":
		c.Level = "warn"
		c.Title = v.Server + " returns SERVFAIL even with checking disabled — not a DNSSEC problem"
		c.Detail = "The authoritative servers fail or don't respond (see the nameserver checks)."
	case v.AD:
		c.Level, c.Title = "ok", v.Server+" validates "+f.Zone+" (AD bit set)"
	case signed:
		c.Level, c.Title = "warn", v.Server+" answers "+f.Zone+" without the AD bit although a DS exists"
		c.Detail = "The resolver didn't treat the answer as validated (e.g. an algorithm it doesn't support)."
	default:
		c.Level, c.Title = "info", v.Server+" answers "+orDash(v.RCode)+" without AD (insecure: not DNSSEC-signed)"
	}
	return c
}

func when(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}
