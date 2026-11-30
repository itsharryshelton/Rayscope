package cfcli

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// SnapshotDiff is what changed between two pulls of the same customer.
type SnapshotDiff struct {
	From        time.Time      `json:"from"` // the older snapshot's pull time
	To          time.Time      `json:"to"`
	Changes     []Change       `json:"changes"`
	Counts      map[string]int `json:"counts"`                // added / removed / changed / notable
	NotCompared []string       `json:"notCompared,omitempty"` // sections only one of the pulls could read
	Truncated   bool           `json:"truncated,omitempty"`
}

// Change is one difference. Level "warn" marks changes that weaken security
// or availability (a record no longer proxied, a rule disabled, a tunnel down).
type Change struct {
	Kind   string `json:"kind"` // zone | record | setting | aop | rule | pageRule | workerRoute | loadBalancer | certificate | customHostname | dnssec | tunnel | pool
	Op     string `json:"op"`   // added | removed | changed
	Zone   string `json:"zone,omitempty"`
	Item   string `json:"item"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Level  string `json:"level,omitempty"` // warn | "" (neutral)
}

const (
	maxDiffChanges     = 2000
	maxHostnameChanges = 100
)

// Diff compares an older snapshot with a newer one. Sections are compared
// only when both pulls read them successfully; the rest are listed in
// NotCompared, so a section that failed once doesn't look like everything
// was deleted.
func Diff(old, cur *Snapshot) SnapshotDiff {
	d := SnapshotDiff{Changes: []Change{}, Counts: map[string]int{"added": 0, "removed": 0, "changed": 0, "notable": 0}}
	if old == nil || cur == nil {
		return d
	}
	d.From, d.To = old.PulledAt, cur.PulledAt
	add := func(c Change) {
		if len(d.Changes) >= maxDiffChanges {
			d.Truncated = true
			return
		}
		d.Changes = append(d.Changes, c)
		d.Counts[c.Op]++
		if c.Level == "warn" {
			d.Counts["notable"]++
		}
	}
	oldZones := map[string]*Zone{}
	for i := range old.Zones {
		oldZones[zoneKey(old.Zones[i])] = &old.Zones[i]
	}
	seen := map[string]bool{}
	for i := range cur.Zones {
		z := &cur.Zones[i]
		k := zoneKey(*z)
		seen[k] = true
		o := oldZones[k]
		if o == nil {
			add(Change{Kind: "zone", Op: "added", Zone: z.Name, Item: z.Name, After: fmt.Sprintf("%s · %d records", firstNonEmptyStr(z.Plan, z.Status), len(z.Records))})
			continue
		}
		diffZone(o, z, add, &d.NotCompared)
	}
	for i := range old.Zones {
		z := old.Zones[i]
		if !seen[zoneKey(z)] {
			add(Change{Kind: "zone", Op: "removed", Zone: z.Name, Item: z.Name, Before: fmt.Sprintf("%d records", len(z.Records)), Level: "warn"})
		}
	}
	diffAccounts(old, cur, add, &d.NotCompared)
	return d
}

func zoneKey(z Zone) string {
	if z.ID != "" {
		return z.ID
	}
	return strings.ToLower(z.Name)
}

func diffZone(o, z *Zone, add func(Change), notCompared *[]string) {
	zn := z.Name
	if o.Plan != z.Plan && o.Plan != "" && z.Plan != "" {
		add(Change{Kind: "zone", Op: "changed", Zone: zn, Item: "plan", Before: o.Plan, After: z.Plan})
	}
	if o.Status != z.Status && o.Status != "" && z.Status != "" {
		add(Change{Kind: "zone", Op: "changed", Zone: zn, Item: "status", Before: o.Status, After: z.Status, Level: warnIf(z.Status != "active")})
	}
	if o.Paused != z.Paused {
		add(Change{Kind: "zone", Op: "changed", Zone: zn, Item: "paused", Before: fmt.Sprint(o.Paused), After: fmt.Sprint(z.Paused), Level: warnIf(z.Paused)})
	}
	diffRecords(zn, o.Records, z.Records, add)

	keys := make([]string, 0, len(z.Settings))
	for k := range z.Settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ov, ok := o.Settings[k]
		if !ok || ov == z.Settings[k] {
			continue
		}
		add(Change{Kind: "setting", Op: "changed", Zone: zn, Item: k, Before: ov, After: z.Settings[k], Level: warnIf(settingWeakened(k, ov, z.Settings[k]))})
	}
	if o.AOP != nil && z.AOP != nil && *o.AOP != *z.AOP {
		add(Change{Kind: "aop", Op: "changed", Zone: zn, Item: "Authenticated Origin Pulls", Before: onOff(*o.AOP), After: onOff(*z.AOP), Level: warnIf(!*z.AOP)})
	}

	switch {
	case o.Config == nil && z.Config == nil:
		return
	case o.Config == nil:
		*notCompared = append(*notCompared, zn+": full config (the earlier pull wasn't a full pull)")
		return
	case z.Config == nil:
		*notCompared = append(*notCompared, zn+": full config (this pull wasn't a full pull)")
		return
	}
	oc, nc := o.Config, z.Config
	both := func(key string) bool {
		a, b := oc.Sections[key], nc.Sections[key]
		if a.Status == "ok" && b.Status == "ok" {
			return true
		}
		if a.Status == "ok" || b.Status == "ok" { // only one pull has the data
			*notCompared = append(*notCompared, fmt.Sprintf("%s: %s (earlier %s, now %s)", zn, SectionNames[key], orNotRead(a.Status), orNotRead(b.Status)))
		}
		return false
	}
	if both(SecRulesets) {
		diffRules(zn, flattenRules(oc.Rulesets), flattenRules(nc.Rulesets), add)
	}
	if both(SecPageRules) {
		diffPageRules(zn, oc.PageRules, nc.PageRules, add)
	}
	if both(SecWorkerRoutes) {
		diffWorkerRoutes(zn, oc.WorkerRoutes, nc.WorkerRoutes, add)
	}
	if both(SecLoadBalancers) {
		diffLBs(zn, oc.LoadBalancers, nc.LoadBalancers, add)
	}
	if both(SecCertPacks) {
		diffCerts(zn, oc.CertPacks, nc.CertPacks, add)
	}
	if both(SecCustomHostnames) {
		diffHostnames(zn, oc.CustomHostnames, nc.CustomHostnames, add)
	}
	if both(SecDNSSEC) && oc.DNSSEC != nil && nc.DNSSEC != nil && oc.DNSSEC.Status != nc.DNSSEC.Status {
		add(Change{Kind: "dnssec", Op: "changed", Zone: zn, Item: "DNSSEC", Before: oc.DNSSEC.Status, After: nc.DNSSEC.Status, Level: warnIf(oc.DNSSEC.Status == "active")})
	}
	if both(SecBotManagement) {
		keys := make([]string, 0, len(nc.BotManagement))
		for k := range nc.BotManagement {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ov, ok := oc.BotManagement[k]; ok && ov != nc.BotManagement[k] {
				add(Change{Kind: "setting", Op: "changed", Zone: zn, Item: "bot_management." + k, Before: ov, After: nc.BotManagement[k]})
			}
		}
	}
}

func orNotRead(s string) string {
	if s == "" {
		return "not read"
	}
	return s
}

func warnIf(b bool) string {
	if b {
		return "warn"
	}
	return ""
}

// settingWeakened reports changes that lower protection.
func settingWeakened(k, before, after string) bool {
	switch k {
	case "ssl":
		rank := map[string]int{"off": 0, "flexible": 1, "full": 2, "strict": 3, "origin_pull": 3}
		return rank[after] < rank[before]
	case "min_tls_version":
		return after < before
	case "always_use_https", "browser_check", "automatic_https_rewrites", "tls_1_3", "opportunistic_encryption":
		return before == "on" && after == "off"
	case "security_level":
		rank := map[string]int{"off": 0, "essentially_off": 0, "low": 1, "medium": 2, "high": 3, "under_attack": 4}
		return rank[after] < rank[before]
	case "development_mode":
		return after == "on"
	}
	return false
}

func recordDesc(r Record) string {
	s := r.Content
	if r.Proxied {
		s += " (proxied)"
	} else if r.Proxiable || r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
		s += " (DNS only)"
	}
	if r.Priority != nil {
		s += fmt.Sprintf(" pri %d", *r.Priority)
	}
	if r.TTL > 1 {
		s += fmt.Sprintf(" ttl %d", r.TTL)
	}
	return s
}

// diffRecords matches records by id, then by type+name+content, and reports
// content, proxied, TTL and priority changes plus additions and removals.
func diffRecords(zone string, old, cur []Record, add func(Change)) {
	byID := map[string]int{}
	for i, r := range old {
		if r.ID != "" {
			byID[r.ID] = i
		}
	}
	usedOld := make([]bool, len(old))
	usedNew := make([]bool, len(cur))
	compare := func(o, n Record) {
		if recordDesc(o) == recordDesc(n) {
			return
		}
		add(Change{Kind: "record", Op: "changed", Zone: zone, Item: n.Type + " " + n.Name, Before: recordDesc(o), After: recordDesc(n),
			Level: warnIf(o.Proxied && !n.Proxied)})
	}
	for j, n := range cur {
		if i, ok := byID[n.ID]; ok && n.ID != "" && !usedOld[i] {
			usedOld[i], usedNew[j] = true, true
			compare(old[i], n)
		}
	}
	key := func(r Record) string { return r.Type + "|" + strings.ToLower(r.Name) + "|" + r.Content }
	byKey := map[string][]int{}
	for i, r := range old {
		if !usedOld[i] {
			byKey[key(r)] = append(byKey[key(r)], i)
		}
	}
	for j, n := range cur {
		if usedNew[j] {
			continue
		}
		if is := byKey[key(n)]; len(is) > 0 {
			i := is[0]
			byKey[key(n)] = is[1:]
			usedOld[i], usedNew[j] = true, true
			compare(old[i], n)
		}
	}
	for j, n := range cur {
		if !usedNew[j] {
			add(Change{Kind: "record", Op: "added", Zone: zone, Item: n.Type + " " + n.Name, After: recordDesc(n)})
		}
	}
	for i, o := range old {
		if !usedOld[i] {
			add(Change{Kind: "record", Op: "removed", Zone: zone, Item: o.Type + " " + o.Name, Before: recordDesc(o)})
		}
	}
}

var phaseLabels = map[string]string{
	"http_request_firewall_custom": "WAF custom", "http_request_firewall_managed": "WAF managed", "http_ratelimit": "rate limiting",
	"http_request_cache_settings": "cache", "http_request_origin": "origin", "http_config_settings": "configuration",
	"http_request_dynamic_redirect": "redirect", "http_request_redirect": "bulk redirect", "http_request_transform": "URL rewrite",
	"http_request_late_transform": "request header", "http_response_headers_transform": "response header",
}

// PhaseLabel names a ruleset phase.
func PhaseLabel(p string) string {
	if l := phaseLabels[p]; l != "" {
		return l
	}
	return p
}

func flattenRules(sets []Ruleset) []Rule {
	var out []Rule
	for _, s := range sets {
		out = append(out, s.Rules...)
	}
	return out
}

func ruleItem(r Rule) string {
	return PhaseLabel(r.Phase) + " rule “" + firstNonEmptyStr(r.Description, r.Ref, r.ID) + "”"
}

func securityPhase(p string) bool {
	return p == "http_request_firewall_custom" || p == "http_request_firewall_managed" || p == "http_ratelimit"
}

func diffRules(zone string, old, cur []Rule, add func(Change)) {
	ob := map[string]Rule{}
	for _, r := range old {
		ob[r.ID] = r
	}
	nb := map[string]bool{}
	for _, n := range cur {
		nb[n.ID] = true
		o, ok := ob[n.ID]
		if !ok {
			add(Change{Kind: "rule", Op: "added", Zone: zone, Item: ruleItem(n), After: ruleDesc(n)})
			continue
		}
		var before, after []string
		field := func(name, a, b string) {
			if a != b {
				before = append(before, name+" "+clip(a, 200))
				after = append(after, name+" "+clip(b, 200))
			}
		}
		field("action", o.Action, n.Action)
		field("enabled", fmt.Sprint(o.Enabled), fmt.Sprint(n.Enabled))
		field("expression", o.Expression, n.Expression)
		field("description", o.Description, n.Description)
		field("params", o.Params, n.Params)
		if len(before) > 0 {
			add(Change{Kind: "rule", Op: "changed", Zone: zone, Item: ruleItem(n), Before: strings.Join(before, "; "), After: strings.Join(after, "; "),
				Level: warnIf(securityPhase(n.Phase) && o.Enabled && !n.Enabled)})
		}
	}
	for _, o := range old {
		if !nb[o.ID] {
			add(Change{Kind: "rule", Op: "removed", Zone: zone, Item: ruleItem(o), Before: ruleDesc(o), Level: warnIf(securityPhase(o.Phase) && o.Enabled)})
		}
	}
}

func ruleDesc(r Rule) string {
	s := r.Action
	if !r.Enabled {
		s += " (disabled)"
	}
	if r.Expression != "" {
		s += " when " + clip(r.Expression, 200)
	}
	if r.Params != "" {
		s += " · " + r.Params
	}
	return s
}

func diffPageRules(zone string, old, cur []PageRule, add func(Change)) {
	desc := func(p PageRule) string { return p.Status + " · " + strings.Join(p.Actions, ", ") }
	ob := map[string]PageRule{}
	for _, p := range old {
		ob[p.ID] = p
	}
	nb := map[string]bool{}
	for _, n := range cur {
		nb[n.ID] = true
		o, ok := ob[n.ID]
		switch {
		case !ok:
			add(Change{Kind: "pageRule", Op: "added", Zone: zone, Item: n.Target, After: desc(n)})
		case desc(o) != desc(n) || o.Target != n.Target:
			add(Change{Kind: "pageRule", Op: "changed", Zone: zone, Item: n.Target, Before: o.Target + " · " + desc(o), After: n.Target + " · " + desc(n)})
		}
	}
	for _, o := range old {
		if !nb[o.ID] {
			add(Change{Kind: "pageRule", Op: "removed", Zone: zone, Item: o.Target, Before: desc(o)})
		}
	}
}

func diffWorkerRoutes(zone string, old, cur []WorkerRoute, add func(Change)) {
	ob := map[string]string{}
	for _, r := range old {
		ob[r.Pattern] = r.Script
	}
	nb := map[string]bool{}
	for _, n := range cur {
		nb[n.Pattern] = true
		s, ok := ob[n.Pattern]
		switch {
		case !ok:
			add(Change{Kind: "workerRoute", Op: "added", Zone: zone, Item: n.Pattern, After: orNoWorker(n.Script)})
		case s != n.Script:
			add(Change{Kind: "workerRoute", Op: "changed", Zone: zone, Item: n.Pattern, Before: orNoWorker(s), After: orNoWorker(n.Script)})
		}
	}
	for _, o := range old {
		if !nb[o.Pattern] {
			add(Change{Kind: "workerRoute", Op: "removed", Zone: zone, Item: o.Pattern, Before: orNoWorker(o.Script)})
		}
	}
}

func orNoWorker(s string) string {
	if s == "" {
		return "(no Worker — route disabled)"
	}
	return s
}

func diffLBs(zone string, old, cur []LoadBalancer, add func(Change)) {
	desc := func(l LoadBalancer) string {
		s := "enabled"
		if !l.Enabled {
			s = "disabled"
		}
		return fmt.Sprintf("%s · pools %s · fallback %s · %s", s, strings.Join(l.DefaultPools, ","), l.FallbackPool, l.SteeringPolicy)
	}
	ob := map[string]LoadBalancer{}
	for _, l := range old {
		ob[l.ID] = l
	}
	nb := map[string]bool{}
	for _, n := range cur {
		nb[n.ID] = true
		o, ok := ob[n.ID]
		switch {
		case !ok:
			add(Change{Kind: "loadBalancer", Op: "added", Zone: zone, Item: n.Name, After: desc(n)})
		case desc(o) != desc(n):
			add(Change{Kind: "loadBalancer", Op: "changed", Zone: zone, Item: n.Name, Before: desc(o), After: desc(n), Level: warnIf(o.Enabled && !n.Enabled)})
		}
	}
	for _, o := range old {
		if !nb[o.ID] {
			add(Change{Kind: "loadBalancer", Op: "removed", Zone: zone, Item: o.Name, Before: desc(o)})
		}
	}
}

func certItem(p CertPack) string {
	return p.Type + " certificate " + strings.Join(firstN(p.Hosts, 3), ", ")
}

func diffCerts(zone string, old, cur []CertPack, add func(Change)) {
	exp := func(p CertPack) string {
		if p.ExpiresOn == nil {
			return ""
		}
		return p.ExpiresOn.Format("2006-01-02")
	}
	ob := map[string]CertPack{}
	for _, p := range old {
		ob[p.ID] = p
	}
	nb := map[string]bool{}
	for _, n := range cur {
		nb[n.ID] = true
		o, ok := ob[n.ID]
		switch {
		case !ok:
			add(Change{Kind: "certificate", Op: "added", Zone: zone, Item: certItem(n), After: n.Status + expiresSuffix(exp(n))})
		case o.Status != n.Status:
			add(Change{Kind: "certificate", Op: "changed", Zone: zone, Item: certItem(n), Before: o.Status, After: n.Status, Level: warnIf(o.Status == "active")})
		case exp(o) != exp(n) && exp(n) != "":
			add(Change{Kind: "certificate", Op: "changed", Zone: zone, Item: certItem(n), Before: "expires " + exp(o), After: "expires " + exp(n) + " (renewed)"})
		}
	}
	for _, o := range old {
		if !nb[o.ID] {
			add(Change{Kind: "certificate", Op: "removed", Zone: zone, Item: certItem(o), Before: o.Status + expiresSuffix(exp(o))})
		}
	}
}

func expiresSuffix(d string) string {
	if d == "" {
		return ""
	}
	return " · expires " + d
}

func diffHostnames(zone string, old, cur []CustomHostname, add func(Change)) {
	n := 0
	emit := func(c Change) {
		n++
		if n <= maxHostnameChanges {
			add(c)
		}
	}
	desc := func(c CustomHostname) string {
		return "hostname " + c.Status + ", SSL " + firstNonEmptyStr(c.SSLStatus, "none")
	}
	ob := map[string]CustomHostname{}
	for _, c := range old {
		ob[c.ID] = c
	}
	nb := map[string]bool{}
	for _, c := range cur {
		nb[c.ID] = true
		o, ok := ob[c.ID]
		switch {
		case !ok:
			emit(Change{Kind: "customHostname", Op: "added", Zone: zone, Item: c.Hostname, After: desc(c)})
		case desc(o) != desc(c):
			emit(Change{Kind: "customHostname", Op: "changed", Zone: zone, Item: c.Hostname, Before: desc(o), After: desc(c),
				Level: warnIf(o.Status == "active" && c.Status != "active" || o.SSLStatus == "active" && c.SSLStatus != "active")})
		}
	}
	for _, c := range old {
		if !nb[c.ID] {
			emit(Change{Kind: "customHostname", Op: "removed", Zone: zone, Item: c.Hostname, Before: desc(c)})
		}
	}
	if n > maxHostnameChanges {
		add(Change{Kind: "customHostname", Op: "changed", Zone: zone, Item: fmt.Sprintf("… %d more custom hostname changes", n-maxHostnameChanges)})
	}
}

func diffAccounts(old, cur *Snapshot, add func(Change), notCompared *[]string) {
	ob := map[string]AccountConfig{}
	for _, a := range old.Accounts {
		ob[a.ID] = a
	}
	for _, a := range cur.Accounts {
		o, ok := ob[a.ID]
		if !ok {
			if old.Full {
				*notCompared = append(*notCompared, "account "+a.ID+": not in the earlier pull")
			}
			continue
		}
		both := func(key string) bool {
			x, y := o.Sections[key], a.Sections[key]
			if x.Status == "ok" && y.Status == "ok" {
				return true
			}
			if x.Status == "ok" || y.Status == "ok" {
				*notCompared = append(*notCompared, fmt.Sprintf("account %s: %s (earlier %s, now %s)", a.ID, SectionNames[key], orNotRead(x.Status), orNotRead(y.Status)))
			}
			return false
		}
		if both(SecTunnels) {
			tb := map[string]Tunnel{}
			for _, t := range o.Tunnels {
				tb[t.ID] = t
			}
			seen := map[string]bool{}
			for _, t := range a.Tunnels {
				seen[t.ID] = true
				ot, ok := tb[t.ID]
				switch {
				case !ok:
					add(Change{Kind: "tunnel", Op: "added", Item: t.Name, After: t.Status})
				case ot.Status != t.Status:
					add(Change{Kind: "tunnel", Op: "changed", Item: t.Name, Before: ot.Status, After: t.Status, Level: warnIf(t.Status == "down" || t.Status == "degraded")})
				}
			}
			for _, t := range o.Tunnels {
				if !seen[t.ID] {
					add(Change{Kind: "tunnel", Op: "removed", Item: t.Name, Before: t.Status})
				}
			}
		}
		if both(SecPools) {
			pb := map[string]LBPool{}
			for _, p := range o.Pools {
				pb[p.ID] = p
			}
			seen := map[string]bool{}
			for _, p := range a.Pools {
				seen[p.ID] = true
				op, ok := pb[p.ID]
				switch {
				case !ok:
					add(Change{Kind: "pool", Op: "added", Item: p.Name, After: p.Health})
				case op.Health != p.Health:
					add(Change{Kind: "pool", Op: "changed", Item: p.Name, Before: op.Health, After: p.Health, Level: warnIf(p.Health == "unhealthy" || p.Health == "degraded")})
				}
			}
			for _, p := range o.Pools {
				if !seen[p.ID] {
					add(Change{Kind: "pool", Op: "removed", Item: p.Name, Before: p.Health})
				}
			}
		}
		if both(SecBulkRedirects) {
			diffRules("", flattenRules(o.Rulesets), flattenRules(a.Rulesets), add)
		}
	}
}

// SnapshotStats summarises a snapshot, shown next to a diff.
type SnapshotStats struct {
	PulledAt        time.Time `json:"pulledAt"`
	Full            bool      `json:"full"`
	Zones           int       `json:"zones"`
	Records         int       `json:"records"`
	Rules           int       `json:"rules"`
	Certificates    int       `json:"certificates"`
	CustomHostnames int       `json:"customHostnames"`
	Tunnels         int       `json:"tunnels"`
}

// Stats counts what a snapshot holds.
func (s *Snapshot) Stats() *SnapshotStats {
	st := &SnapshotStats{PulledAt: s.PulledAt, Full: s.Full, Zones: len(s.Zones), Records: s.RecordCount()}
	for _, z := range s.Zones {
		if z.Config == nil {
			continue
		}
		st.Rules += len(flattenRules(z.Config.Rulesets))
		st.Certificates += len(z.Config.CertPacks)
		st.CustomHostnames += len(z.Config.CustomHostnames)
	}
	for _, a := range s.Accounts {
		st.Tunnels += len(a.Tunnels)
	}
	return st
}

// Empty reports whether nothing changed.
func (d SnapshotDiff) Empty() bool { return len(d.Changes) == 0 }

// Summary is a one-line description of the diff.
func (d SnapshotDiff) Summary() string {
	if d.Empty() {
		s := "no changes"
		if len(d.NotCompared) > 0 {
			s += fmt.Sprintf(" · %d section(s) not compared", len(d.NotCompared))
		}
		return s
	}
	parts := []string{}
	for _, k := range []string{"added", "removed", "changed"} {
		if n := d.Counts[k]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
		}
	}
	if n := d.Counts["notable"]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d notable", n))
	}
	return strings.Join(parts, " · ")
}
