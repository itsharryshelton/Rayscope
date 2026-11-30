package cfcli

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// Finding is one configuration audit result.
type Finding struct {
	ID       string `json:"id"`       // check id, e.g. ssl.flexible
	Severity string `json:"severity"` // bad | warn | info
	Zone     string `json:"zone,omitempty"`
	Host     string `json:"host,omitempty"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix,omitempty"`
	DocsURL  string `json:"docsUrl,omitempty"`
}

// Docs links used by findings (developers.cloudflare.com only).
const (
	docsSSLFlexible     = "https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/flexible/"
	docsSSLStrict       = "https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/"
	docsMinTLS          = "https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/"
	docsAlwaysHTTPS     = "https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/"
	docsAOP             = "https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/zone-level/"
	docsProtectOrigin   = "https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/"
	docsProxyStatus     = "https://developers.cloudflare.com/dns/proxy-status/"
	docsManagedRules    = "https://developers.cloudflare.com/waf/managed-rules/"
	docsSecurityLevel   = "https://developers.cloudflare.com/waf/tools/security-level/"
	docsCustomRules     = "https://developers.cloudflare.com/waf/custom-rules/"
	docsCertStatuses    = "https://developers.cloudflare.com/ssl/reference/certificate-statuses/"
	docsDCV             = "https://developers.cloudflare.com/ssl/edge-certificates/changing-dcv-method/methods/"
	docsSaaSValidation  = "https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/security/certificate-management/issue-and-validate/validate-certificates/troubleshooting/"
	docsLBHealth        = "https://developers.cloudflare.com/load-balancing/understand-basics/health-details/"
	docsTunnelHealth    = "https://developers.cloudflare.com/tunnel/monitoring/"
	docsDNSSEC          = "https://developers.cloudflare.com/dns/dnssec/"
	docsDevMode         = "https://developers.cloudflare.com/cache/reference/development-mode/"
	docsPageRulesMigrat = "https://developers.cloudflare.com/rules/reference/page-rules-migration/"
)

var severityRank = map[string]int{"bad": 0, "warn": 1, "info": 2}

// Audit judges a snapshot's configuration. It only judges what the pull read:
// sections that weren't pulled, or that the plan/token couldn't read, become
// "not checked" info findings. Findings are sorted worst first.
func Audit(s *Snapshot) []Finding { return AuditAt(s, time.Now()) }

// AuditAt is Audit with a fixed clock (certificate expiry).
func AuditAt(s *Snapshot, now time.Time) []Finding {
	out := []Finding{}
	if s == nil {
		return out
	}
	add := func(f Finding) { out = append(out, f) }
	if !s.Full {
		add(Finding{ID: "not-checked.full", Severity: "info", Title: "Full configuration not pulled",
			Detail: "This snapshot holds DNS records and origin-protection settings only, so WAF rules, certificates, custom hostnames, load balancers, Tunnels, DNSSEC and the wider zone settings were not checked.",
			Fix:    "Pull again with Full config (CLI: customer pull <id> --full)."})
	}
	ex := exposureIndex(s)
	poolUsers := map[string][]string{} // pool id -> load balancers using it
	poolZone := map[string]string{}    // pool id -> first zone using it
	for _, z := range s.Zones {
		auditZone(z, s, ex, now, add)
		if z.Config == nil || z.Config.Sections[SecLoadBalancers].Status != "ok" {
			continue
		}
		for _, lb := range z.Config.LoadBalancers {
			for _, pid := range append(append([]string{}, lb.DefaultPools...), lb.FallbackPool) {
				if pid == "" {
					continue
				}
				if !contains(poolUsers[pid], lb.Name) {
					poolUsers[pid] = append(poolUsers[pid], lb.Name)
				}
				if poolZone[pid] == "" {
					poolZone[pid] = z.Name
				}
			}
		}
	}
	for _, a := range s.Accounts {
		auditAccount(a, poolUsers, poolZone, now, add)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		if a.Zone != b.Zone {
			return a.Zone < b.Zone
		}
		return a.ID < b.ID
	})
	return out
}

// exposure is which origin IPs proxied records point at, and which DNS-only
// A/AAAA records publish them.
type exposure struct {
	proxiedIPs map[string][]string // ip -> proxied hostnames
	greyByIP   map[string][]string // ip -> DNS-only hostnames
}

func exposureIndex(s *Snapshot) exposure {
	ex := exposure{proxiedIPs: map[string][]string{}, greyByIP: map[string][]string{}}
	for _, z := range s.Zones {
		for _, r := range z.Records {
			ip, ok := originIP(r)
			if !ok {
				continue
			}
			if r.Proxied {
				ex.proxiedIPs[ip] = appendUniq(ex.proxiedIPs[ip], r.Name)
			} else {
				ex.greyByIP[ip] = appendUniq(ex.greyByIP[ip], r.Name)
			}
		}
	}
	return ex
}

// originIP returns the record's address when it is an A/AAAA record pointing
// at a public, non-Cloudflare IP.
func originIP(r Record) (string, bool) {
	if r.Type != "A" && r.Type != "AAAA" {
		return "", false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(r.Content))
	if err != nil || probe.IsCloudflareIP(ip.String()) || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return "", false
	}
	return ip.String(), true
}

func appendUniq(xs []string, v string) []string {
	if contains(xs, v) {
		return xs
	}
	return append(xs, v)
}

// sensitiveLabel matches host labels that usually name something that should
// not be reachable around Cloudflare.
var sensitiveLabel = regexp.MustCompile(`^(admin|administrator|vpn|ssh|sftp|ftp|origin|origin-?www|direct|direct-connect|cpanel|whm|webmin|plesk|dev|develop|development|staging|stage|stg|test|testing|uat|qa|preprod|pre-prod|internal|intranet|jenkins|gitlab|git|jira|db|database|mysql|postgres|phpmyadmin|pma|rdp|backend|backup|old|legacy|beta|mgmt|panel)([-_.]?[0-9]+)?(-.+)?$`)

func sensitiveName(host, zone string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), "."+strings.ToLower(zone))
	if h == strings.ToLower(zone) {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if sensitiveLabel.MatchString(l) {
			return true
		}
	}
	return false
}

// planTier reduces a plan name ("Free Website", "Pro Website", …) to a tier.
func planTier(plan string) string {
	p := strings.ToLower(plan)
	for _, t := range []string{"enterprise", "business", "pro", "free"} {
		if strings.Contains(p, t) {
			return t
		}
	}
	return ""
}

func auditZone(z Zone, s *Snapshot, ex exposure, now time.Time, add func(Finding)) {
	f := func(id, sev, title, detail, fix, docs string) Finding {
		return Finding{ID: id, Severity: sev, Zone: z.Name, Title: title, Detail: detail, Fix: fix, DocsURL: docs}
	}
	var notChecked []string
	settingsPulled := len(z.Settings) > 0 || z.AOP != nil
	setting := func(k, label string) (string, bool) {
		v, ok := z.Settings[k]
		if !ok {
			why := "not pulled"
			if settingsPulled {
				why = "not readable with this token"
			}
			notChecked = append(notChecked, label+" ("+why+")")
		}
		return v, ok
	}

	// ---- origin protection settings ----
	if v, ok := setting("ssl", "SSL/TLS mode"); ok {
		const fix = "Install a certificate on the origin (a free Cloudflare Origin CA certificate is enough) and set SSL/TLS encryption mode to Full (strict)."
		switch v {
		case "off":
			add(f("ssl.off", "bad", "SSL/TLS encryption mode is Off",
				"Visitors can't reach proxied hostnames over HTTPS; Cloudflare serves them over plain HTTP only.", fix, docsSSLStrict))
		case "flexible":
			add(f("ssl.flexible", "bad", "SSL/TLS encryption mode is Flexible",
				"Cloudflare talks to the origin over plain HTTP, so traffic between Cloudflare and the origin is unencrypted, and an origin that redirects to HTTPS causes redirect loops.", fix, docsSSLFlexible))
		case "full":
			add(f("ssl.full", "warn", "SSL/TLS encryption mode is Full, not Full (strict)",
				"Cloudflare encrypts to the origin but doesn't validate the origin's certificate, so anyone on the path can present any certificate.", fix, docsSSLStrict))
		}
	}
	if v, ok := setting("min_tls_version", "minimum TLS version"); ok && (v == "1.0" || v == "1.1") {
		add(f("tls.min", "warn", "Minimum TLS version is "+v,
			"Clients can still negotiate TLS "+v+", which is deprecated (RFC 8996) and fails PCI DSS.",
			"Raise Minimum TLS Version to 1.2 (check legacy clients first).", docsMinTLS))
	}
	if v, ok := setting("always_use_https", "Always Use HTTPS"); ok && v == "off" {
		add(f("https.always", "warn", "Always Use HTTPS is off",
			"Plain HTTP requests are served instead of being redirected to HTTPS (unless a redirect rule or the origin does it).",
			"Turn on Always Use HTTPS, or add a redirect rule for http:// requests.", docsAlwaysHTTPS))
	}
	if v, ok := setting("security_level", "Security Level"); ok {
		switch v {
		case "essentially_off", "off":
			add(f("security_level.off", "warn", "Security Level is "+v,
				"Requests from IPs with a poor reputation are not challenged.",
				"Set Security Level to medium (or rely on WAF custom rules with an explicit threat-score policy).", docsSecurityLevel))
		case "under_attack":
			add(f("security_level.under_attack", "info", "I'm Under Attack mode is on",
				"Every visitor gets a JavaScript challenge, which breaks API clients and monitoring. Fine during an attack; easy to forget afterwards.",
				"Lower Security Level once the attack is over.", docsSecurityLevel))
		}
	}
	if s.Full {
		if v, ok := setting("development_mode", "Development Mode"); ok && v == "on" {
			add(f("dev_mode.on", "warn", "Development Mode is on",
				"Cloudflare's cache is bypassed for the whole zone, so every request goes to the origin. It turns itself off after three hours.",
				"Turn Development Mode off once you've finished testing.", docsDevMode))
		}
	}

	// ---- origin IPs and DNS ----
	var proxiedHosts []string
	var leaked []string // "grey.host → ip (origin of www)"
	for _, r := range z.Records {
		ip, ok := originIP(r)
		if !ok {
			continue
		}
		if r.Proxied {
			proxiedHosts = appendUniq(proxiedHosts, r.Name)
			continue
		}
		if users := ex.proxiedIPs[ip]; len(users) > 0 {
			leaked = append(leaked, fmt.Sprintf("%s → %s (origin of %s)", r.Name, ip, strings.Join(firstN(users, 3), ", ")))
			add(Finding{ID: "dns.origin-leak", Severity: "bad", Zone: z.Name, Host: r.Name,
				Title:  "DNS-only record publishes the origin IP of proxied hosts",
				Detail: fmt.Sprintf("%s %s → %s is grey-cloud, and %s is also the origin of proxied %s. Anyone can resolve it and send traffic straight to the origin, bypassing the WAF, rate limiting and bot management.", r.Type, r.Name, ip, ip, strings.Join(firstN(users, 5), ", ")),
				Fix:    "Proxy the record if it's web traffic, or move it to a different IP; then lock the origin firewall to Cloudflare's IP ranges (or use a Tunnel) — the IP is already public.", DocsURL: docsProtectOrigin})
			continue
		}
		if sensitiveName(r.Name, z.Name) {
			add(Finding{ID: "dns.sensitive-grey", Severity: "warn", Zone: z.Name, Host: r.Name,
				Title:  "Sensitive-looking hostname is DNS-only",
				Detail: fmt.Sprintf("%s %s → %s is not proxied, so the address is public and the service is reachable without Cloudflare in front.", r.Type, r.Name, ip),
				Fix:    "Proxy it, restrict it to a VPN / Cloudflare Access, or remove the record if it's stale.", DocsURL: docsProxyStatus})
		}
	}
	if z.AOP != nil && !*z.AOP && len(proxiedHosts) > 0 {
		sev := "warn"
		detail := fmt.Sprintf("The origin can't tell Cloudflare's requests from anyone else's. %d proxied host(s) point at origin IPs (%s).", len(proxiedHosts), strings.Join(firstN(proxiedHosts, 5), ", "))
		if len(leaked) > 0 {
			sev = "bad"
			detail += " Some of those IPs are published by DNS-only records: " + strings.Join(firstN(leaked, 3), "; ") + "."
		}
		add(f("aop.off", sev, "Authenticated Origin Pulls is off", detail,
			"Enable zone-level Authenticated Origin Pulls and require Cloudflare's client certificate at the origin, or allow only Cloudflare's IP ranges / use a Tunnel.", docsAOP))
	} else if z.AOP == nil && settingsPulled && len(proxiedHosts) > 0 {
		notChecked = append(notChecked, "Authenticated Origin Pulls (not readable)")
	} else if z.AOP == nil && !settingsPulled {
		notChecked = append(notChecked, "Authenticated Origin Pulls (not pulled)")
	}

	// ---- full config ----
	if c := z.Config; c != nil {
		ok := func(key string) bool {
			sec, has := c.Sections[key]
			if has && sec.Status == "ok" {
				return true
			}
			why := "not pulled"
			if has {
				why = sectionReason(sec)
			}
			notChecked = append(notChecked, SectionNames[key]+" ("+why+")")
			return false
		}
		if ok(SecRulesets) {
			auditRules(z, c.Rulesets, add)
		}
		if ok(SecPageRules) {
			auditPageRules(z, c.PageRules, add)
		}
		if ok(SecCertPacks) {
			auditCerts(z, c.CertPacks, now, add)
		}
		if ok(SecCustomHostnames) {
			auditCustomHostnames(z, c.CustomHostnames, add)
		}
		if ok(SecDNSSEC) && c.DNSSEC != nil {
			switch c.DNSSEC.Status {
			case "pending":
				add(f("dnssec.pending", "warn", "DNSSEC is pending",
					"DNSSEC is enabled at Cloudflare, but the DS record hasn't been seen at the registrar yet, so the zone isn't signed for resolvers.",
					"Add the DS record (from the DNSSEC settings) at the registrar. If the registrar supports it, CDS/CDNSKEY can do this automatically.", docsDNSSEC))
			case "error":
				add(f("dnssec.error", "bad", "DNSSEC is in an error state",
					"Cloudflare reports a DNSSEC error, which usually means the DS record at the registrar doesn't match Cloudflare's key. Validating resolvers may fail to resolve the zone.",
					"Compare the registrar's DS record with the one in Cloudflare's DNSSEC settings and fix or remove it.", docsDNSSEC))
			case "disabled":
				add(f("dnssec.disabled", "info", "DNSSEC is off",
					"Responses aren't signed, so resolvers can't detect spoofed answers for this zone.",
					"Enable DNSSEC and add the DS record at the registrar.", docsDNSSEC))
			}
		}
		// Load balancers and bot management are inventory here; pool health
		// is judged per account.
		ok(SecLoadBalancers)
	}
	if len(notChecked) > 0 {
		add(Finding{ID: "not-checked", Severity: "info", Zone: z.Name, Title: fmt.Sprintf("Not checked: %d item(s)", len(notChecked)),
			Detail: strings.Join(notChecked, "; ") + ".",
			Fix:    "Pull with Full config, and give the cf profile's token read access to the missing areas (Zone Settings, Firewall Services / WAF, SSL and Certificates, DNS, Load Balancers, Cloudflare Tunnel)."})
	}
}

// catchAll matches expressions that match every request.
var catchAll = regexp.MustCompile(`^\(?\s*(true|http\.request\.uri\.path\s+(contains\s+"/"|wildcard\s+"/?\*"|matches\s+"(\^/|\.\*|\^\.\*)")|http\.request\.uri\.path\s+ne\s+""|ip\.src\s+ne\s+0\.0\.0\.0)\s*\)?$`)

func auditRules(z Zone, sets []Ruleset, add func(Finding)) {
	tier := planTier(z.Plan)
	var managed *Ruleset
	var custom *Ruleset
	for i := range sets {
		switch sets[i].Phase {
		case "http_request_firewall_managed":
			managed = &sets[i]
		case "http_request_firewall_custom":
			custom = &sets[i]
		}
	}
	// Managed rules.
	enabled, disabled := map[string]bool{}, 0
	if managed != nil {
		for _, r := range managed.Rules {
			if r.Action != "execute" {
				continue
			}
			if r.Enabled && !strings.Contains(r.Params, "ruleset disabled") {
				enabled[r.Executes] = true
			} else {
				disabled++
			}
		}
	}
	note := ""
	if disabled > 0 {
		note = fmt.Sprintf(" %d deployment(s) exist but are disabled.", disabled)
	}
	switch {
	case len(enabled) == 0 && tier == "free":
		add(Finding{ID: "waf.managed.none", Severity: "info", Zone: z.Name, Title: "No managed WAF ruleset deployment found",
			Detail: "The zone's managed-rules entry point runs no ruleset." + note + " Free plans can deploy the Cloudflare Free Managed Ruleset (high-impact, widely exploited vulnerabilities); the full Cloudflare Managed Ruleset needs Pro or higher.",
			Fix:    "Security → WAF → Managed rules: deploy the Cloudflare Free Managed Ruleset (check the dashboard, which may show it as enabled by default).", DocsURL: docsManagedRules})
	case len(enabled) == 0:
		plan := z.Plan
		if plan == "" {
			plan = "this"
		}
		add(Finding{ID: "waf.managed.none", Severity: "warn", Zone: z.Name, Title: "No WAF managed ruleset deployed",
			Detail: "The zone's managed-rules entry point runs no ruleset." + note + " The " + plan + " plan includes the Cloudflare Managed Ruleset and the OWASP Core Ruleset.",
			Fix:    "Security → WAF → Managed rules: deploy the Cloudflare Managed Ruleset (start in log mode if false positives are a concern).", DocsURL: docsManagedRules})
	case tier != "free" && tier != "" && !enabled[CloudflareManagedRuleset]:
		var names []string
		for id := range enabled {
			names = append(names, rulesetName(id, nil))
		}
		sort.Strings(names)
		add(Finding{ID: "waf.managed.partial", Severity: "info", Zone: z.Name, Title: "Cloudflare Managed Ruleset not deployed",
			Detail: "Deployed: " + strings.Join(names, ", ") + ". The " + z.Plan + " plan includes the broader Cloudflare Managed Ruleset.",
			Fix:    "Deploy the Cloudflare Managed Ruleset alongside (or instead of) the Free Managed Ruleset.", DocsURL: docsManagedRules})
	}
	// Custom rules.
	if custom == nil {
		return
	}
	var off []string
	for _, r := range custom.Rules {
		name := firstNonEmptyStr(r.Description, r.ID)
		if !r.Enabled {
			off = append(off, name)
			continue
		}
		if !catchAll.MatchString(strings.TrimSpace(r.Expression)) {
			continue
		}
		sev, what := "info", "applies to every request"
		switch normAction(r.Action) {
		case "block", "challenge", "jschallenge", "managedchallenge":
			sev, what = "warn", r.Action+"s every request (anything not skipped earlier)"
		case "skip":
			sev, what = "warn", "skips security for every request ("+r.Params+")"
		}
		add(Finding{ID: "waf.custom.catch-all", Severity: sev, Zone: z.Name, Title: "Custom rule “" + name + "” matches every request",
			Detail: fmt.Sprintf("Expression %q %s.", r.Expression, what),
			Fix:    "Narrow the expression to the traffic it is meant for, or disable the rule if it was temporary.", DocsURL: docsCustomRules})
	}
	if len(off) > 0 {
		add(Finding{ID: "waf.custom.disabled", Severity: "info", Zone: z.Name, Title: fmt.Sprintf("%d disabled custom rule(s)", len(off)),
			Detail: "Disabled: " + strings.Join(firstN(off, 8), "; ") + ". Disabled rules are often leftovers from an incident, or protection someone switched off while debugging.",
			Fix:    "Re-enable the ones that should be active and delete the rest.", DocsURL: docsCustomRules})
	}
}

func auditPageRules(z Zone, prs []PageRule, add func(Finding)) {
	active := 0
	for _, p := range prs {
		if p.Status != "active" {
			continue
		}
		active++
		for _, a := range p.Actions {
			id, val, _ := strings.Cut(a, "=")
			risky := ""
			switch {
			case id == "ssl" && (val == "off" || val == "flexible"):
				risky = "lowers SSL/TLS mode to " + val
			case id == "security_level" && (val == "essentially_off" || val == "off"):
				risky = "turns Security Level off"
			case id == "disable_security":
				risky = "disables security features"
			case id == "waf" && val == "off":
				risky = "turns the WAF off"
			case id == "browser_check" && val == "off":
				risky = "turns Browser Integrity Check off"
			}
			if risky != "" {
				add(Finding{ID: "page_rule.weakens", Severity: "warn", Zone: z.Name, Host: p.Target,
					Title:  "Page Rule " + risky,
					Detail: fmt.Sprintf("Page Rule for %s: %s.", p.Target, strings.Join(p.Actions, ", ")),
					Fix:    "Check the rule is still needed; migrate it to a Configuration Rule scoped as narrowly as possible.", DocsURL: docsPageRulesMigrat})
			}
		}
	}
	if active > 0 {
		add(Finding{ID: "page_rule.legacy", Severity: "info", Zone: z.Name, Title: fmt.Sprintf("%d active legacy Page Rule(s)", active),
			Detail: "Page Rules are deprecated in favour of Rules (redirect, cache, configuration, origin and transform rules).",
			Fix:    "Plan the migration; Page Rules take precedence over some newer rules, which makes behaviour hard to predict.", DocsURL: docsPageRulesMigrat})
	}
}

var pendingCert = map[string]bool{"initializing": true, "pending_validation": true, "pending_issuance": true, "pending_deployment": true, "holding_deployment": true}

func auditCerts(z Zone, packs []CertPack, now time.Time, add func(Finding)) {
	for _, p := range packs {
		host := ""
		if len(p.Hosts) > 0 {
			host = p.Hosts[0]
		}
		desc := fmt.Sprintf("%s certificate pack for %s", p.Type, strings.Join(firstN(p.Hosts, 6), ", "))
		if p.CA != "" {
			desc += " (" + p.CA + ")"
		}
		errs := ""
		if len(p.ValidationErrors) > 0 {
			errs = " Validation errors: " + strings.Join(firstN(p.ValidationErrors, 3), "; ") + "."
		}
		switch {
		case strings.HasSuffix(p.Status, "_timed_out") || p.Status == "expired":
			add(Finding{ID: "cert.failed", Severity: "bad", Zone: z.Name, Host: host, Title: "Certificate pack " + p.Status,
				Detail: desc + " is " + p.Status + "." + errs,
				Fix:    "Fix domain control validation (" + firstNonEmptyStr(p.ValidationMethod, "txt/http") + ") and restart validation.", DocsURL: docsCertStatuses})
		case pendingCert[p.Status]:
			add(Finding{ID: "cert.pending", Severity: "warn", Zone: z.Name, Host: host, Title: "Certificate pack stuck in " + p.Status,
				Detail: desc + " is " + p.Status + " (validation method " + firstNonEmptyStr(p.ValidationMethod, "unknown") + ")." + errs,
				Fix:    "Check the DCV records / HTTP token are reachable (CAA records must allow the CA), then restart validation.", DocsURL: docsDCV})
		case p.Status == "active" && p.ExpiresOn != nil:
			days := p.ExpiresOn.Sub(now).Hours() / 24
			if days >= 30 {
				continue
			}
			sev, title := "warn", fmt.Sprintf("Certificate expires in %d days", int(days))
			if days < 7 {
				sev = "bad"
			}
			if days < 0 {
				title = "Certificate has expired"
			}
			add(Finding{ID: "cert.expiry", Severity: sev, Zone: z.Name, Host: host, Title: title,
				Detail: fmt.Sprintf("%s expires %s. Universal and advanced certificates renew automatically about 30 days before expiry, so one this close usually means renewal is stuck on validation.%s", desc, p.ExpiresOn.Format("2006-01-02"), errs),
				Fix:    "Check the pack's validation status and DCV records (and CAA records), or renew/replace a custom certificate.", DocsURL: docsCertStatuses})
		}
	}
}

func auditCustomHostnames(z Zone, chs []CustomHostname, add func(Finding)) {
	var bad, warn []string
	first := ""
	for _, c := range chs {
		hostOK := c.Status == "active" || c.Status == "active_redeploying"
		sslOK := c.SSLStatus == "" || c.SSLStatus == "active" || c.SSLStatus == "staging_active"
		if hostOK && sslOK && len(c.Errors) == 0 {
			continue
		}
		line := fmt.Sprintf("%s (hostname %s, SSL %s)", c.Hostname, firstNonEmptyStr(c.Status, "?"), firstNonEmptyStr(c.SSLStatus, "?"))
		if len(c.Errors) > 0 {
			line += ": " + clip(c.Errors[0], 160)
		}
		if first == "" {
			first = c.Hostname
		}
		if strings.HasSuffix(c.SSLStatus, "_timed_out") || c.SSLStatus == "expired" || c.Status == "blocked" || c.Status == "moved" || c.Status == "test_failed" {
			bad = append(bad, line)
		} else {
			warn = append(warn, line)
		}
	}
	n := len(bad) + len(warn)
	if n == 0 {
		return
	}
	sev := "warn"
	if len(bad) > 0 {
		sev = "bad"
	}
	examples := append(append([]string{}, bad...), warn...)
	add(Finding{ID: "saas.validation", Severity: sev, Zone: z.Name, Host: first,
		Title:  fmt.Sprintf("%d custom hostname(s) not active or failing validation", n),
		Detail: strings.Join(firstN(examples, 10), "; ") + ".",
		Fix:    "Have the customer add the ownership (TXT) and DCV records or the CNAME to your SaaS target, and check CAA records; timed-out validations must be restarted.", DocsURL: docsSaaSValidation})
}

func auditAccount(a AccountConfig, users map[string][]string, poolZone map[string]string, now time.Time, add func(Finding)) {
	var notChecked []string
	ok := func(key string) bool {
		sec, has := a.Sections[key]
		if has && sec.Status == "ok" {
			return true
		}
		if has && sec.Status != "ok" {
			notChecked = append(notChecked, SectionNames[key]+" ("+sectionReason(sec)+")")
		}
		return false
	}
	if ok(SecPools) {
		for _, p := range a.Pools {
			if p.Health != "unhealthy" && p.Health != "degraded" {
				continue
			}
			sev := "warn"
			if p.Health == "unhealthy" {
				sev = "bad"
			}
			used := "not used by a load balancer in the pulled zones"
			if u := users[p.ID]; len(u) > 0 {
				used = "used by " + strings.Join(u, ", ")
			} else if sev == "bad" {
				sev = "warn"
			}
			var down []string
			for _, o := range p.Origins {
				if o.Healthy != nil && !*o.Healthy {
					down = append(down, fmt.Sprintf("%s (%s): %s", firstNonEmptyStr(o.Name, o.Address), o.Address, firstNonEmptyStr(o.Failure, "unhealthy")))
				}
			}
			detail := fmt.Sprintf("Pool %s is %s (%s); %s.", p.Name, p.Health, firstNonEmptyStr(p.Detail, "from the pool listing"), used)
			if len(down) > 0 {
				detail += " Unhealthy origins: " + strings.Join(firstN(down, 6), "; ") + "."
			}
			add(Finding{ID: "lb.pool." + p.Health, Severity: sev, Zone: poolZone[p.ID], Host: p.Name,
				Title: "Load-balancer pool " + p.Name + " is " + p.Health, Detail: detail,
				Fix:     "Check the failing origins and the monitor (path, expected codes, Host header); traffic fails over to other pools only if they are healthy.",
				DocsURL: docsLBHealth})
		}
	}
	if ok(SecTunnels) {
		for _, t := range a.Tunnels {
			switch t.Status {
			case "down":
				sev, since := "bad", ""
				if t.InactiveAt != nil {
					since = " since " + t.InactiveAt.Format("2006-01-02 15:04 MST")
					if now.Sub(*t.InactiveAt) > 30*24*time.Hour {
						sev = "warn"
					}
				}
				add(Finding{ID: "tunnel.down", Severity: sev, Host: t.Name, Title: "Tunnel " + t.Name + " is down",
					Detail: "No cloudflared connector is connected" + since + ". Public hostnames and private routes on this tunnel fail (Cloudflare returns 1033).",
					Fix:    "Restart cloudflared where it runs and check it can reach Cloudflare on port 7844; delete the tunnel if it's no longer used.", DocsURL: docsTunnelHealth})
			case "degraded":
				add(Finding{ID: "tunnel.degraded", Severity: "warn", Host: t.Name, Title: "Tunnel " + t.Name + " is degraded",
					Detail: fmt.Sprintf("%d active connection(s) (%s); a healthy connector holds four. Some connections are failing, so there is less redundancy.", t.Connections, strings.Join(t.Colos, ", ")),
					Fix:    "Check the connector host's network and cloudflared logs; run a second replica for redundancy.", DocsURL: docsTunnelHealth})
			}
		}
	}
	ok(SecBulkRedirects)
	if len(notChecked) > 0 {
		add(Finding{ID: "not-checked.account", Severity: "info", Host: "account " + a.ID,
			Title:  fmt.Sprintf("Account %s… not fully checked", a.ID[:min(8, len(a.ID))]),
			Detail: strings.Join(notChecked, "; ") + ".",
			Fix:    "Give the token account-level read access (Load Balancing: Monitors and Pools, Cloudflare Tunnel, Account Rulesets) if these matter."})
	}
}

// sectionReason says why a section wasn't judged.
func sectionReason(sec Section) string {
	switch {
	case sec.Status == "unsupported":
		return "this cf version has no command to read it"
	case sec.Detail != "":
		return sec.Status + ": " + clip(sec.Detail, 120)
	}
	return sec.Status
}

func firstN(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	out := append([]string{}, xs[:n]...)
	return append(out, fmt.Sprintf("… %d more", len(xs)-n))
}

// AuditCounts tallies findings by severity.
func AuditCounts(fs []Finding) map[string]int {
	out := map[string]int{"bad": 0, "warn": 0, "info": 0}
	for _, f := range fs {
		out[f.Severity]++
	}
	return out
}
