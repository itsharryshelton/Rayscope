package probe

import (
	"context"
	"fmt"
	"strings"
)

// CAA (RFC 8659 climb vs Cloudflare's CAs) and partial (CNAME) setup checks.

// ---- CAA ----

// caaRecord is one CAA property.
type caaRecord struct {
	Flags uint8
	Tag   string
	Value string
	Owner string
}

func (r caaRecord) String() string { return fmt.Sprintf("%d %s %q", r.Flags, r.Tag, r.Value) }

func parseCAA(owner string, rd []byte) (caaRecord, bool) {
	if len(rd) < 2 || int(rd[1])+2 > len(rd) {
		return caaRecord{}, false
	}
	return caaRecord{Flags: rd[0], Tag: strings.ToLower(string(rd[2 : 2+rd[1]])), Value: string(rd[2+rd[1]:]), Owner: fqdn(owner)}, true
}

// caaStep is the CAA lookup at one name of the climb.
type caaStep struct {
	Name    string
	RCode   string
	Records []caaRecord
	Err     string
}

// caaRelevance is the RFC 8659 climb for one name.
type caaRelevance struct {
	Steps []caaStep
	Rel   *caaStep // the relevant RRset (or the failed lookup that ended the climb); nil = none anywhere
}

func (c *dnsChecker) caaAt(ctx context.Context, d string) caaStep {
	c.mu.Lock()
	if s, ok := c.caa[d]; ok {
		c.mu.Unlock()
		return s
	}
	c.mu.Unlock()
	s := caaStep{Name: d}
	r, err := c.q(ctx, c.resolver, d, "CAA", queryOpts{RD: true})
	if err != nil {
		s.Err = err.Error()
	} else {
		s.RCode = r.RCode
		for _, rr := range r.Answer {
			if rr.Type == "CAA" {
				if rec, ok := parseCAA(rr.Name, rr.RData); ok {
					s.Records = append(s.Records, rec)
				}
			}
		}
	}
	c.mu.Lock()
	c.caa[d] = s
	c.mu.Unlock()
	return s
}

// caaClimb finds the relevant CAA RRset for name (RFC 8659 §3): the first
// non-empty CAA RRset at name or a parent, below the root. CAA queries chase
// CNAMEs, so a hostname that CNAMEs elsewhere takes the target's CAA. A lookup
// that fails (SERVFAIL, timeout) ends the climb: CAs refuse to issue then.
func (c *dnsChecker) caaClimb(ctx context.Context, name string) caaRelevance {
	var r caaRelevance
	for d := name; d != ""; d = parentName(d) {
		s := c.caaAt(ctx, d)
		r.Steps = append(r.Steps, s)
		if s.Err != "" || (s.RCode != "NOERROR" && s.RCode != "NXDOMAIN") || len(s.Records) > 0 {
			r.Rel = &r.Steps[len(r.Steps)-1]
			return r
		}
	}
	return r
}

var knownCAATags = map[string]bool{"issue": true, "issuewild": true, "iodef": true, "contactemail": true, "contactphone": true, "issuemail": true, "issuevmc": true}

// caaEval is what a relevant CAA RRset allows.
type caaEval struct {
	Unrestricted    bool
	Permitted       []string // Cloudflare CA names permitted
	Blocked         []string // Cloudflare CA names not permitted
	Allowed         []string // every issuer domain the set names
	Params          []string // permitting values that carry restricting parameters
	CriticalUnknown string
	UsesIssuewild   bool
}

// evalCAA applies RFC 8659 §4 to recs for an FQDN or (wildcard) a Wildcard
// Domain Name request, against Cloudflare's CAs.
func evalCAA(recs []caaRecord, wildcard bool) caaEval {
	var e caaEval
	var issue, wild []caaRecord
	for _, r := range recs {
		switch r.Tag {
		case "issue":
			issue = append(issue, r)
		case "issuewild":
			wild = append(wild, r)
		default:
			if r.Flags&0x80 != 0 && !knownCAATags[r.Tag] {
				e.CriticalUnknown = r.Tag
			}
		}
	}
	set := issue
	if wildcard && len(wild) > 0 {
		set, e.UsesIssuewild = wild, true
	}
	if e.CriticalUnknown != "" {
		for _, ca := range CloudflareCAs {
			e.Blocked = append(e.Blocked, ca.Name)
		}
		return e
	}
	if len(set) == 0 {
		e.Unrestricted = true
		for _, ca := range CloudflareCAs {
			e.Permitted = append(e.Permitted, ca.Name)
		}
		return e
	}
	allowed := map[string]string{} // issuer -> parameters
	for _, r := range set {
		issuer, params, _ := strings.Cut(r.Value, ";")
		issuer = fqdn(issuer)
		if issuer == "" {
			continue // "issue ;" forbids issuance
		}
		if _, ok := allowed[issuer]; !ok {
			e.Allowed = append(e.Allowed, issuer)
		}
		allowed[issuer] = strings.TrimSpace(params)
	}
	for _, ca := range CloudflareCAs {
		p, ok := allowed[ca.Domain]
		if !ok {
			e.Blocked = append(e.Blocked, ca.Name)
			continue
		}
		e.Permitted = append(e.Permitted, ca.Name)
		lp := strings.ToLower(p)
		if strings.Contains(lp, "accounturi") || strings.Contains(lp, "validationmethods") {
			e.Params = append(e.Params, ca.Domain+"; "+p)
		}
	}
	return e
}

func caaFixRecords(tag string) string {
	var p []string
	for _, ca := range CloudflareCAs {
		p = append(p, fmt.Sprintf("0 %s %q", tag, ca.CAA))
	}
	return strings.Join(p, " · ")
}

// caaCheck turns a climb into a check. subject is what's being issued for:
// the hostname, or "*.zone" for Universal SSL's wildcard.
func caaCheck(id, subject string, rel caaRelevance, wildcard bool) DNSCheck {
	c := DNSCheck{ID: id}
	for _, s := range rel.Steps {
		line := "CAA " + s.Name + ": "
		switch {
		case s.Err != "":
			line += "lookup failed: " + s.Err
		case len(s.Records) > 0:
			var rs []string
			for _, r := range s.Records {
				x := r.String()
				if r.Owner != "" && r.Owner != s.Name {
					x += " (via CNAME " + r.Owner + ")"
				}
				rs = append(rs, x)
			}
			line += strings.Join(rs, " · ")
		default:
			line += "none (" + s.RCode + ")"
		}
		c.Evidence = append(c.Evidence, line)
	}
	if rel.Rel == nil {
		c.Level = "ok"
		c.Title = "CAA: no records for " + subject + " or its parents — any CA may issue, Cloudflare's included"
		return c
	}
	at := rel.Rel.Name
	if rel.Rel.Err != "" || len(rel.Rel.Records) == 0 {
		c.Level = "warn"
		c.Title = "CAA lookup failed at " + at + " (" + firstNonEmpty(rel.Rel.Err, rel.Rel.RCode) + ")"
		c.Detail = "CAs must read CAA before issuing; when the lookup fails they refuse, so Universal SSL can't issue or renew for " + subject + "."
		c.Fix = "Fix the authoritative DNS for " + at + " so CAA queries answer (an empty answer is fine) — often lame nameservers, a broken DNSSEC chain, or a DNS provider that mishandles CAA."
		return c
	}
	e := evalCAA(rel.Rel.Records, wildcard)
	kind := "issue"
	if wildcard {
		kind = "issuewild"
	}
	where := "at " + at
	if owner := rel.Rel.Records[0].Owner; owner != "" && owner != at {
		where += " (via CNAME to " + owner + ")"
	}
	tagUsed := "issue"
	if e.UsesIssuewild {
		tagUsed = "issuewild"
	}
	var cas []string
	for _, ca := range CloudflareCAs {
		cas = append(cas, ca.Name)
	}
	switch {
	case e.Unrestricted:
		c.Level = "ok"
		c.Title = "CAA " + where + " doesn't restrict " + when(wildcard, "wildcard ") + "issuance for " + subject
		c.Detail = "The RRset has no " + kind + " property that applies, so any CA may issue."
	case e.CriticalUnknown != "":
		c.Level = "bad"
		c.Title = "CAA " + where + " has a critical unknown property (" + e.CriticalUnknown + ") — no CA will issue for " + subject
		c.Fix = "Remove the critical flag (128) from the " + e.CriticalUnknown + " record, or the record itself."
	case len(e.Permitted) == 0:
		c.Level = "bad"
		c.Title = "CAA blocks Cloudflare's CAs — Universal SSL can't issue or renew for " + subject
		c.Detail = fmt.Sprintf("The relevant CAA RRset %s only permits %s. Cloudflare issues Universal, Advanced and Total TLS certificates from %s.",
			where, joinOr(e.Allowed, "no CA at all"), strings.Join(cas, ", "))
		c.Fix = "Add at " + at + ": " + caaFixRecords(tagUsed) + ". On Cloudflare DNS with Universal SSL these are added automatically once the zone has any CAA record; if they're missing, the blocking records live in another zone (a parent or a CNAME target)."
	case len(e.Blocked) > 0:
		c.Level = "warn"
		c.Title = "CAA permits only some of Cloudflare's CAs for " + subject + ": " + strings.Join(e.Permitted, ", ")
		c.Detail = "Not permitted: " + strings.Join(e.Blocked, ", ") + ". Cloudflare picks the CA for Universal SSL and may switch CA at renewal; an Advanced certificate ordered from a blocked CA fails validation."
		c.Fix = "To leave Cloudflare free to issue, add at " + at + ": " + caaFixRecords(tagUsed) + "."
	default:
		c.Level = "ok"
		c.Title = "CAA " + where + " permits Cloudflare's CAs for " + subject
	}
	if len(e.Params) > 0 && c.Level != "bad" {
		c.Level = worstLevel(c.Level, "warn")
		c.Evidence = append(c.Evidence, "Permitted with parameters that can restrict the account or validation method: "+strings.Join(e.Params, " · "))
		c.Detail = strings.TrimSpace(c.Detail + " accounturi/validationmethods parameters may exclude the ACME account or method Cloudflare uses.")
	}
	if !e.Unrestricted && e.CriticalUnknown == "" {
		backup := false
		for _, a := range e.Allowed {
			if a == cloudflareBackupCA {
				backup = true
			}
		}
		if !backup {
			c.Evidence = append(c.Evidence, "sectigo.com (Cloudflare's backup certificates only) is not permitted")
		}
	}
	return c
}

func caaChecks(name, zone string, nameRel, wildRel caaRelevance) []DNSCheck {
	nameC := caaCheck("caa", name, nameRel, false)
	wildC := caaCheck("caa-wildcard", "*."+zone, wildRel, true)
	if nameC.Level == wildC.Level && sameRel(nameRel, wildRel) && evalEqual(nameRel, wildRel) {
		if nameRel.Rel == nil {
			nameC.Title = "CAA: no records for " + name + " or its parents — any CA may issue, Cloudflare's included"
		} else {
			nameC.Title += " (and the *." + zone + " wildcard)"
		}
		return []DNSCheck{nameC}
	}
	return []DNSCheck{nameC, wildC}
}

func sameRel(a, b caaRelevance) bool {
	if a.Rel == nil || b.Rel == nil {
		return a.Rel == nil && b.Rel == nil
	}
	return a.Rel.Name == b.Rel.Name
}

func evalEqual(a, b caaRelevance) bool {
	if a.Rel == nil || b.Rel == nil {
		return a.Rel == nil && b.Rel == nil
	}
	ea, eb := evalCAA(a.Rel.Records, false), evalCAA(b.Rel.Records, true)
	return strings.Join(ea.Permitted, ",") == strings.Join(eb.Permitted, ",") && ea.CriticalUnknown == eb.CriticalUnknown
}

// ---- partial (CNAME) setup ----

type partialFacts struct {
	Name  string
	Chain []string // CNAME targets in order
	RCode string
	IPs   []string
	Err   string
}

func (c *dnsChecker) partial(ctx context.Context, name string) partialFacts {
	f := partialFacts{Name: name}
	r, err := c.recurse(ctx, name, "A", true)
	if err != nil {
		f.Err = err.Error()
		return f
	}
	f.RCode = r.RCode
	f.Chain = cnameChain(name, r.Answer)
	for _, rr := range r.Answer {
		if rr.Type == "A" {
			f.IPs = append(f.IPs, rr.Data)
		}
	}
	if len(f.Chain) > 0 && len(f.IPs) == 0 && r.denies(f.Chain[len(f.Chain)-1]) {
		f.RCode = "NXDOMAIN" // includes a compact denial (NOERROR + NSEC with NXNAME)
	}
	return f
}

// cnameChain follows CNAME records from name through an answer section.
func cnameChain(name string, answer []dnsRR) []string {
	var chain []string
	cur := fqdn(name)
	for hops := 0; hops < 16; hops++ {
		next := ""
		for _, rr := range answer {
			if rr.Type == "CNAME" && fqdn(rr.Name) == cur {
				next = fqdn(rr.Data)
				break
			}
		}
		if next == "" {
			break
		}
		chain = append(chain, next)
		cur = next
	}
	return chain
}

const partialSuffix = ".cdn.cloudflare.net"

func partialChecks(f partialFacts, zoneOnCloudflare bool) []DNSCheck {
	target := ""
	for _, t := range f.Chain {
		if strings.HasSuffix(t, partialSuffix) {
			target = t
			break
		}
	}
	if target == "" {
		return nil
	}
	ev := []string{"CNAME chain: " + f.Name + " → " + strings.Join(f.Chain, " → ")}
	if len(f.IPs) > 0 {
		ev = append(ev, "A: "+strings.Join(f.IPs, ", "))
	}
	if host := strings.TrimSuffix(target, partialSuffix); host != f.Name {
		ev = append(ev, "The target is for hostname "+host+", not "+f.Name+" — Cloudflare routes by the Host header, so "+f.Name+" must also exist in the Cloudflare zone")
	}
	c := DNSCheck{ID: "partial", Evidence: ev}
	cfAll := len(f.IPs) > 0
	for _, ip := range f.IPs {
		if !IsCloudflareIP(ip) {
			cfAll = false
		}
	}
	switch {
	case f.Err != "":
		c.Level, c.Title = "warn", "Partial (CNAME) setup via "+target+"; the target couldn't be resolved: "+f.Err
	case f.RCode == "NXDOMAIN" || len(f.IPs) == 0:
		c.Level = "bad"
		c.Title = "Partial (CNAME) setup is broken: " + target + " doesn't resolve"
		c.Detail = target + " returns " + orDash(f.RCode) + " with no addresses: Cloudflare isn't proxying this hostname — the record was deleted or set to DNS only in the Cloudflare zone, or the zone isn't active (moved, deleted or pending verification)."
		c.Fix = "In the Cloudflare zone, make sure " + strings.TrimSuffix(target, partialSuffix) + " exists and is proxied (orange cloud) and the zone is Active (TXT verification for partial setups); otherwise point the CNAME back at the origin."
	case !cfAll:
		c.Level = "warn"
		c.Title = "Partial (CNAME) setup via " + target + ", but it resolves to non-Cloudflare IPs"
	default:
		c.Level = "ok"
		c.Title = "Partial (CNAME) setup: " + f.Name + " → " + target + " → Cloudflare"
		c.Detail = "Authoritative DNS stays with the current provider; this hostname is proxied by Cloudflare through the CNAME."
		if zoneOnCloudflare {
			c.Detail = "The zone itself is on Cloudflare nameservers, yet this hostname points at a partial-setup target (often a hostname proxied by another Cloudflare account)."
		}
	}
	return []DNSCheck{c}
}
