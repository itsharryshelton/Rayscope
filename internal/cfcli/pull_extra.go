package cfcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// A full pull (PullSpec.Full) adds, per zone, the configuration a Cloudflare
// engineer reviews — rules, page rules, Workers routes, load balancers,
// certificates, custom hostnames, DNSSEC, bot management and more settings —
// and, per account, Tunnels, load-balancer pools and Bulk Redirects. Every
// section is read independently: a failure (often the plan or the token's
// permissions) is recorded in that section's status and never stops the pull.
// Every read is a GET.

// Section is how one part of a full pull went. The audit only judges sections
// whose status is "ok".
type Section struct {
	Status string `json:"status"` // ok | unavailable (plan/permission) | unsupported (this cf has no command) | error | skipped
	Detail string `json:"detail,omitempty"`
	Count  int    `json:"count,omitempty"`
}

// Section keys.
const (
	SecRulesets        = "rulesets"
	SecPageRules       = "pageRules"
	SecWorkerRoutes    = "workerRoutes"
	SecLoadBalancers   = "loadBalancers"
	SecCertPacks       = "certificatePacks"
	SecCustomHostnames = "customHostnames"
	SecDNSSEC          = "dnssec"
	SecBotManagement   = "botManagement"
	SecTunnels         = "tunnels"
	SecPools           = "pools"
	SecBulkRedirects   = "bulkRedirects"
)

// SectionNames are human labels for section keys.
var SectionNames = map[string]string{
	SecRulesets: "Rules (rulesets)", SecPageRules: "Page Rules", SecWorkerRoutes: "Workers routes",
	SecLoadBalancers: "Load balancers", SecCertPacks: "Certificate packs", SecCustomHostnames: "Custom hostnames",
	SecDNSSEC: "DNSSEC", SecBotManagement: "Bot management", SecTunnels: "Tunnels", SecPools: "Load-balancer pools",
	SecBulkRedirects: "Bulk Redirects",
}

// ZoneConfig is what a full pull reads for one zone.
type ZoneConfig struct {
	Sections        map[string]Section `json:"sections"`
	Rulesets        []Ruleset          `json:"rulesets,omitempty"`
	PageRules       []PageRule         `json:"pageRules,omitempty"`
	WorkerRoutes    []WorkerRoute      `json:"workerRoutes,omitempty"`
	LoadBalancers   []LoadBalancer     `json:"loadBalancers,omitempty"`
	CertPacks       []CertPack         `json:"certificatePacks,omitempty"`
	CustomHostnames []CustomHostname   `json:"customHostnames,omitempty"`
	DNSSEC          *DNSSEC            `json:"dnssec,omitempty"`
	BotManagement   map[string]string  `json:"botManagement,omitempty"`
}

// AccountConfig is what a full pull reads for one account.
type AccountConfig struct {
	ID       string             `json:"id"`
	Sections map[string]Section `json:"sections"`
	Tunnels  []Tunnel           `json:"tunnels,omitempty"`
	Pools    []LBPool           `json:"pools,omitempty"`
	Rulesets []Ruleset          `json:"rulesets,omitempty"` // account entry points (Bulk Redirects)
}

// Ruleset is a zone (or account) phase entry point and its rules.
type Ruleset struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Phase string `json:"phase"`
	Rules []Rule `json:"rules"`
}

// Rule is one rule in an entry point ruleset.
type Rule struct {
	ID          string `json:"id"`
	Ref         string `json:"ref,omitempty"`
	Phase       string `json:"phase"`
	Description string `json:"description,omitempty"`
	Expression  string `json:"expression,omitempty"`
	Action      string `json:"action,omitempty"`
	Params      string `json:"params,omitempty"` // action parameters (and rate limit), summarised
	Enabled     bool   `json:"enabled"`
	Executes    string `json:"executes,omitempty"` // for execute rules: the ruleset id run
}

// PageRule is a legacy Page Rule.
type PageRule struct {
	ID       string   `json:"id"`
	Target   string   `json:"target"`
	Actions  []string `json:"actions"`
	Priority int      `json:"priority,omitempty"`
	Status   string   `json:"status"`
}

// WorkerRoute maps a URL pattern to a Worker.
type WorkerRoute struct {
	ID      string `json:"id,omitempty"`
	Pattern string `json:"pattern"`
	Script  string `json:"script,omitempty"`
}

// LoadBalancer is a zone load balancer. Pool health lives on the account's
// pools (AccountConfig.Pools).
type LoadBalancer struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Enabled        bool     `json:"enabled"`
	Proxied        bool     `json:"proxied"`
	SteeringPolicy string   `json:"steeringPolicy,omitempty"`
	DefaultPools   []string `json:"defaultPools,omitempty"`
	FallbackPool   string   `json:"fallbackPool,omitempty"`
}

// LBPool is a load-balancer pool with its health as seen from Cloudflare's
// health-check regions.
type LBPool struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Enabled  bool       `json:"enabled"`
	Monitor  string     `json:"monitor,omitempty"`
	Origins  []LBOrigin `json:"origins,omitempty"`
	Health   string     `json:"health"` // healthy | degraded | unhealthy | unknown | disabled
	Detail   string     `json:"detail,omitempty"`
	MinOrigs int        `json:"minimumOrigins,omitempty"`
}

// LBOrigin is one origin in a pool.
type LBOrigin struct {
	Name    string  `json:"name"`
	Address string  `json:"address"`
	Enabled bool    `json:"enabled"`
	Weight  float64 `json:"weight,omitempty"`
	Healthy *bool   `json:"healthy,omitempty"`
	Failure string  `json:"failure,omitempty"`
}

// Tunnel is a Cloudflare Tunnel (or WARP connector) in an account.
type Tunnel struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Type        string     `json:"type,omitempty"`
	Status      string     `json:"status"` // healthy | degraded | down | inactive
	Connections int        `json:"connections"`
	Colos       []string   `json:"colos,omitempty"`
	Versions    []string   `json:"versions,omitempty"`
	ActiveAt    *time.Time `json:"activeAt,omitempty"`
	InactiveAt  *time.Time `json:"inactiveAt,omitempty"`
}

// CertPack is an edge certificate pack.
type CertPack struct {
	ID               string     `json:"id"`
	Type             string     `json:"type"`
	Status           string     `json:"status"`
	Hosts            []string   `json:"hosts"`
	CA               string     `json:"ca,omitempty"`
	ValidationMethod string     `json:"validationMethod,omitempty"`
	ExpiresOn        *time.Time `json:"expiresOn,omitempty"`
	ValidationErrors []string   `json:"validationErrors,omitempty"`
}

// CustomHostname is an SSL for SaaS custom hostname.
type CustomHostname struct {
	ID         string   `json:"id"`
	Hostname   string   `json:"hostname"`
	Status     string   `json:"status"`
	SSLStatus  string   `json:"sslStatus,omitempty"`
	SSLMethod  string   `json:"sslMethod,omitempty"`
	Errors     []string `json:"errors,omitempty"` // SSL validation and hostname verification errors
	CreatedAt  string   `json:"createdAt,omitempty"`
	OriginHost string   `json:"originHost,omitempty"`
}

// DNSSEC is a zone's DNSSEC state.
type DNSSEC struct {
	Status     string `json:"status"` // active | pending | disabled | pending-disabled | error
	Algorithm  string `json:"algorithm,omitempty"`
	KeyTag     int    `json:"keyTag,omitempty"`
	DS         string `json:"ds,omitempty"`
	ModifiedOn string `json:"modifiedOn,omitempty"`
}

// ConfigPhases are the zone entry-point phases a full pull reads. Bulk
// Redirects (http_request_redirect) are account-level and read per account.
var ConfigPhases = []string{
	"http_request_firewall_custom", "http_request_firewall_managed", "http_ratelimit",
	"http_request_cache_settings", "http_request_origin", "http_config_settings",
	"http_request_dynamic_redirect", "http_request_transform", "http_request_late_transform",
	"http_response_headers_transform",
}

// ExtraZoneSettings are the zone settings a full pull reads on top of
// ZoneSettings.
var ExtraZoneSettings = []string{
	"automatic_https_rewrites", "opportunistic_encryption", "http3", "0rtt", "browser_check",
	"development_mode", "cache_level", "always_online", "email_obfuscation", "hotlink_protection",
	"ip_geolocation", "websockets", "origin_max_http_version",
}

const (
	maxCustomHostnames = 500
	maxPoolHealthReads = 25
)

// Well-known managed rulesets, used when the zone's ruleset list doesn't name
// the one an execute rule runs.
var managedRulesetNames = map[string]string{
	"efb7b8c949ac4650a09736fc376e9aee": "Cloudflare Managed Ruleset",
	"4814384a9e5d4991b9815dcfc25d2f1f": "Cloudflare OWASP Core Ruleset",
	"c2e184081120413c86c3ab7e14069605": "Cloudflare Exposed Credentials Check",
	"77454fe2d30c4220b5701f6fdfb893ba": "Cloudflare Free Managed Ruleset",
	"e22d83c647c64a3eae91b71b499d988e": "Cloudflare Sensitive Data Detection",
}

// Managed ruleset ids the audit cares about.
const (
	CloudflareManagedRuleset = "efb7b8c949ac4650a09736fc376e9aee"
	FreeManagedRuleset       = "77454fe2d30c4220b5701f6fdfb893ba"
)

// reader is the part of Runner a full pull needs; tests substitute a fake.
type reader interface {
	getJSON(ctx context.Context, o Options, out any, args ...string) error
	verifiedJSON(ctx context.Context, o Options, out any, args ...string) error
}

// verifiedJSON runs a command through Get (a --dry-run must show a GET to
// api.cloudflare.com first) and decodes its JSON. It is used for command
// forms this package can't be sure about, e.g. ones newer cf versions add.
func (r *Runner) verifiedJSON(ctx context.Context, o Options, out any, args ...string) error {
	b, _, err := r.Get(ctx, o, args)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("cf %s: unexpected output (%v): %s", commandWords(args), err, clip(string(b), 200))
	}
	return nil
}

// sectionStatus classifies a read error.
func sectionStatus(err error) Section {
	msg := err.Error()
	l := strings.ToLower(msg)
	if isUnknownCommand(err) {
		return Section{Status: "unsupported", Detail: "this cf version has no command for it (" + clip(msg, 200) + ")"}
	}
	for _, k := range []string{"403", "forbidden", "entitlement", "not entitled", "not permitted", "unauthorized", "not authorized", "not allowed", "not enabled", "requires", "upgrade"} {
		if strings.Contains(l, k) {
			return Section{Status: "unavailable", Detail: clip(msg, 400)}
		}
	}
	return Section{Status: "error", Detail: clip(msg, 400)}
}

func isNotFound(err error) bool {
	l := strings.ToLower(err.Error())
	return strings.Contains(l, "404") || strings.Contains(l, "not found") || strings.Contains(l, "could not find")
}

// pullConfig reads the full configuration for zones (in place) and returns
// the account-level configuration.
func pullConfig(ctx context.Context, g reader, spec PullSpec, zones []Zone) []AccountConfig {
	grp := newGroup(6)
	var mu sync.Mutex
	set := func(sections map[string]Section, key string, s Section) {
		mu.Lock()
		sections[key] = s
		mu.Unlock()
	}
	for i := range zones {
		z := &zones[i]
		cfg := &ZoneConfig{Sections: map[string]Section{}}
		z.Config = cfg
		o := spec.Options
		zoneErr := func(err error) {
			mu.Lock()
			z.Errors = append(z.Errors, err.Error())
			mu.Unlock()
		}
		// section runs one read and records its status; "error" results also
		// go to the zone's errors like the rest of the pull.
		section := func(key string, f func() (int, error)) {
			grp.run(func() {
				n, err := f()
				if errors.Is(err, errCapped) {
					set(cfg.Sections, key, Section{Status: "ok", Count: n, Detail: fmt.Sprintf("first %d only", n)})
					return
				}
				if err != nil {
					s := sectionStatus(err)
					if s.Status == "error" {
						zoneErr(err)
					}
					set(cfg.Sections, key, s)
					return
				}
				set(cfg.Sections, key, Section{Status: "ok", Count: n})
			})
		}
		for _, sid := range ExtraZoneSettings {
			grp.run(func() {
				var v struct {
					Value any `json:"value"`
				}
				if err := g.getJSON(ctx, o, &v, "zones", "settings", "get", sid, "--zone", z.ID); err != nil {
					// A setting the zone or plan doesn't have is just absent
					// (the audit lists it as not checked); report real failures.
					if !isUnknownCommand(err) && !isNotFound(err) && !strings.Contains(strings.ToLower(err.Error()), "invalid") && sectionStatus(err).Status == "error" {
						zoneErr(err)
					}
					return
				}
				mu.Lock()
				if z.Settings == nil {
					z.Settings = map[string]string{}
				}
				z.Settings[sid] = settingString(v.Value)
				mu.Unlock()
			})
		}
		section(SecRulesets, func() (int, error) {
			rs, err := zoneRulesets(ctx, g, o, z.ID)
			mu.Lock()
			cfg.Rulesets = rs
			mu.Unlock()
			n := 0
			for _, r := range rs {
				n += len(r.Rules)
			}
			return n, err
		})
		section(SecPageRules, func() (int, error) {
			var raw []apiPageRule
			if err := g.getJSON(ctx, o, &raw, "page-rules", "list", "--zone", z.ID); err != nil {
				return 0, err
			}
			prs := make([]PageRule, 0, len(raw))
			for _, p := range raw {
				prs = append(prs, p.toPageRule())
			}
			sort.SliceStable(prs, func(a, b int) bool { return prs[a].Priority > prs[b].Priority })
			mu.Lock()
			cfg.PageRules = prs
			mu.Unlock()
			return len(prs), nil
		})
		section(SecWorkerRoutes, func() (int, error) {
			var raw []WorkerRoute
			if err := g.verifiedJSON(ctx, o, &raw, "workers", "routes", "list", "--zone", z.ID); err != nil {
				return 0, err
			}
			sort.Slice(raw, func(a, b int) bool { return raw[a].Pattern < raw[b].Pattern })
			mu.Lock()
			cfg.WorkerRoutes = raw
			mu.Unlock()
			return len(raw), nil
		})
		section(SecLoadBalancers, func() (int, error) {
			var raw []apiLoadBalancer
			if err := g.getJSON(ctx, o, &raw, "load-balancers", "account", "list", "--zone", z.ID); err != nil {
				return 0, err
			}
			lbs := make([]LoadBalancer, 0, len(raw))
			for _, lb := range raw {
				lbs = append(lbs, LoadBalancer{ID: lb.ID, Name: lb.Name, Enabled: lb.Enabled == nil || *lb.Enabled, Proxied: lb.Proxied,
					SteeringPolicy: lb.SteeringPolicy, DefaultPools: lb.DefaultPools, FallbackPool: lb.FallbackPool})
			}
			mu.Lock()
			cfg.LoadBalancers = lbs
			mu.Unlock()
			return len(lbs), nil
		})
		section(SecCertPacks, func() (int, error) {
			var all []CertPack
			for page := 1; page <= 5; page++ {
				var raw []apiCertPack
				if err := g.getJSON(ctx, o, &raw, "ssl", "certificate-packs", "list", "--zone", z.ID, "--status", "all", "--per-page", "50", "--page", fmt.Sprint(page)); err != nil {
					if page > 1 {
						break
					}
					return 0, err
				}
				for _, p := range raw {
					all = append(all, p.toCertPack())
				}
				if len(raw) < 50 {
					break
				}
			}
			mu.Lock()
			cfg.CertPacks = all
			mu.Unlock()
			return len(all), nil
		})
		section(SecCustomHostnames, func() (int, error) {
			var all []CustomHostname
			capped := false
			for page := 1; ; page++ {
				var raw []apiCustomHostname
				if err := g.getJSON(ctx, o, &raw, "custom-hostnames", "list", "--zone", z.ID, "--per-page", "50", "--page", fmt.Sprint(page)); err != nil {
					if page > 1 {
						break
					}
					return 0, err
				}
				for _, ch := range raw {
					all = append(all, ch.toCustomHostname())
				}
				if len(raw) < 50 {
					break
				}
				if len(all) >= maxCustomHostnames {
					capped = true
					break
				}
			}
			mu.Lock()
			cfg.CustomHostnames = all
			mu.Unlock()
			if capped {
				return len(all), errCapped
			}
			return len(all), nil
		})
		section(SecDNSSEC, func() (int, error) {
			var d apiDNSSEC
			if err := g.getJSON(ctx, o, &d, "dns", "dnssec", "get", "--zone", z.ID); err != nil {
				return 0, err
			}
			mu.Lock()
			cfg.DNSSEC = &DNSSEC{Status: d.Status, Algorithm: settingString(d.Algorithm), KeyTag: d.KeyTag, DS: d.DS, ModifiedOn: d.ModifiedOn}
			mu.Unlock()
			return 0, nil
		})
		section(SecBotManagement, func() (int, error) {
			var bm map[string]any
			if err := g.getJSON(ctx, o, &bm, "bot-management", "get", "--zone", z.ID); err != nil {
				return 0, err
			}
			out := map[string]string{}
			for k, v := range bm {
				switch v.(type) {
				case bool, string, float64:
					out[k] = onOff(v)
				}
			}
			mu.Lock()
			cfg.BotManagement = out
			mu.Unlock()
			return 0, nil
		})
	}
	grp.wait()
	for i := range zones {
		sort.Strings(zones[i].Errors)
	}
	return pullAccounts(ctx, g, spec, zones)
}

// errCapped marks a list read that stopped at its cap; the section is ok.
var errCapped = errors.New("list capped")

// pullAccounts reads Tunnels, load-balancer pools (with health) and Bulk
// Redirects for each account the zones belong to.
func pullAccounts(ctx context.Context, g reader, spec PullSpec, zones []Zone) []AccountConfig {
	var ids []string
	seen := map[string]bool{}
	add := func(id string) {
		if hexID.MatchString(id) && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	add(spec.AccountID)
	for _, z := range zones {
		add(z.AccountID)
	}
	out := make([]AccountConfig, len(ids))
	grp := newGroup(4)
	var mu sync.Mutex
	for i, id := range ids {
		ac := &out[i]
		*ac = AccountConfig{ID: id, Sections: map[string]Section{}}
		o := spec.Options
		o.AccountID = id
		set := func(key string, n int, err error) {
			s := Section{Status: "ok", Count: n}
			if err != nil {
				s = sectionStatus(err)
			}
			mu.Lock()
			ac.Sections[key] = s
			mu.Unlock()
		}
		grp.run(func() {
			ts, err := accountTunnels(ctx, g, o)
			mu.Lock()
			ac.Tunnels = ts
			mu.Unlock()
			set(SecTunnels, len(ts), err)
		})
		grp.run(func() {
			ps, err := accountPools(ctx, g, o)
			mu.Lock()
			ac.Pools = ps
			mu.Unlock()
			set(SecPools, len(ps), err)
		})
		grp.run(func() {
			var rs apiFullRuleset
			err := g.getJSON(ctx, o, &rs, "rulesets", "entrypoint", "get", "http_request_redirect")
			if err != nil && isNotFound(err) {
				set(SecBulkRedirects, 0, nil)
				return
			}
			if err == nil {
				r := rs.toRuleset(nil)
				r.Phase = "http_request_redirect"
				mu.Lock()
				ac.Rulesets = append(ac.Rulesets, r)
				mu.Unlock()
				set(SecBulkRedirects, len(r.Rules), nil)
				return
			}
			set(SecBulkRedirects, 0, err)
		})
	}
	grp.wait()
	return out
}

// zoneRulesets lists the zone's rulesets and reads the entry points for
// ConfigPhases. When the listing may be truncated, phases it didn't show are
// read directly by phase.
func zoneRulesets(ctx context.Context, g reader, o Options, zoneID string) ([]Ruleset, error) {
	var list []rulesetMeta
	if err := g.getJSON(ctx, o, &list, "rulesets", "list", "--zone", zoneID, "--per-page", "50"); err != nil {
		return nil, err
	}
	names := map[string]string{}
	want := map[string]bool{}
	for _, p := range ConfigPhases {
		want[p] = true
	}
	found := map[string]bool{}
	var out []Ruleset
	var firstErr error
	for _, m := range list {
		if m.Name != "" {
			names[m.ID] = m.Name
		}
	}
	read := func(args ...string) {
		var rs apiFullRuleset
		if err := g.getJSON(ctx, o, &rs, args...); err != nil {
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
			return
		}
		if rs.Phase == "" || !want[rs.Phase] || found[rs.Phase] {
			return
		}
		found[rs.Phase] = true
		out = append(out, rs.toRuleset(names))
	}
	for _, m := range list {
		if m.Kind == "zone" && want[m.Phase] && hexID.MatchString(m.ID) {
			read("rulesets", "get", m.ID, "--zone", zoneID)
		}
	}
	if len(list) >= 50 {
		for _, p := range ConfigPhases {
			if !found[p] {
				read("rulesets", "entrypoint", "get", p, "--zone", zoneID)
			}
		}
	}
	order := map[string]int{}
	for i, p := range ConfigPhases {
		order[p] = i
	}
	sort.Slice(out, func(a, b int) bool { return order[out[a].Phase] < order[out[b].Phase] })
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func accountTunnels(ctx context.Context, g reader, o Options) ([]Tunnel, error) {
	var all []Tunnel
	for page := 1; page <= 5; page++ {
		var raw []apiTunnel
		if err := g.getJSON(ctx, o, &raw, "tunnels", "list", "--is-deleted", "false", "--per-page", "100", "--page", fmt.Sprint(page)); err != nil {
			if page > 1 {
				break
			}
			return nil, err
		}
		for _, t := range raw {
			all = append(all, t.toTunnel())
		}
		if len(raw) < 100 {
			break
		}
	}
	sort.SliceStable(all, func(a, b int) bool { return all[a].Name < all[b].Name })
	return all, nil
}

func accountPools(ctx context.Context, g reader, o Options) ([]LBPool, error) {
	var raw []apiPool
	if err := g.getJSON(ctx, o, &raw, "load-balancers", "pools", "list"); err != nil {
		return nil, err
	}
	pools := make([]LBPool, len(raw))
	grp := newGroup(4)
	for i, p := range raw {
		pools[i] = p.toPool()
		if !pools[i].Enabled || i >= maxPoolHealthReads || !hexID.MatchString(p.ID) {
			continue
		}
		lp := &pools[i]
		grp.run(func() {
			var h apiPoolHealth
			if err := g.getJSON(ctx, o, &h, "load-balancers", "pools", "health", "get", lp.ID); err != nil {
				if lp.Detail == "" {
					lp.Detail = "health details unavailable: " + clip(err.Error(), 200)
				}
				return
			}
			applyPoolHealth(lp, h)
		})
	}
	grp.wait()
	sort.SliceStable(pools, func(a, b int) bool { return pools[a].Name < pools[b].Name })
	return pools, nil
}

// applyPoolHealth folds per-region health checks into the pool and its
// origins: an origin is unhealthy if any region reports it unhealthy; the
// pool is unhealthy when every region says so, degraded when some do.
func applyPoolHealth(p *LBPool, h apiPoolHealth) {
	regions, bad := 0, 0
	type agg struct {
		seen, bad int
		reason    string
	}
	origins := map[string]*agg{}
	for region, ph := range h.PopHealth {
		_ = region
		regions++
		if ph.Healthy != nil && !*ph.Healthy {
			bad++
		}
		for _, om := range ph.Origins {
			for addr, oh := range om {
				a := origins[addr]
				if a == nil {
					a = &agg{}
					origins[addr] = a
				}
				a.seen++
				if oh.Healthy != nil && !*oh.Healthy {
					a.bad++
					if a.reason == "" {
						a.reason = oh.FailureReason
					}
				}
			}
		}
	}
	if regions == 0 {
		return
	}
	switch {
	case bad == 0:
		p.Health = "healthy"
	case bad == regions:
		p.Health = "unhealthy"
	default:
		p.Health = "degraded"
	}
	p.Detail = fmt.Sprintf("%d of %d health-check regions report the pool unhealthy", bad, regions)
	if bad == 0 {
		p.Detail = fmt.Sprintf("healthy in all %d health-check regions", regions)
	}
	for i := range p.Origins {
		o := &p.Origins[i]
		a := origins[o.Address]
		if a == nil {
			a = origins[o.Name]
		}
		if a == nil {
			continue
		}
		ok := a.bad == 0
		o.Healthy = &ok
		if !ok {
			o.Failure = fmt.Sprintf("unhealthy in %d of %d regions", a.bad, a.seen)
			if a.reason != "" && !strings.EqualFold(a.reason, "No failures") {
				o.Failure += ": " + a.reason
			}
		}
	}
}

// ---------- API shapes ----------

type apiFullRuleset struct {
	ID    string        `json:"id"`
	Name  string        `json:"name"`
	Kind  string        `json:"kind"`
	Phase string        `json:"phase"`
	Rules []apiFullRule `json:"rules"`
}

type apiFullRule struct {
	ID               string         `json:"id"`
	Ref              string         `json:"ref"`
	Action           string         `json:"action"`
	Description      string         `json:"description"`
	Expression       string         `json:"expression"`
	Enabled          *bool          `json:"enabled"`
	ActionParameters map[string]any `json:"action_parameters"`
	Ratelimit        map[string]any `json:"ratelimit"`
}

func (rs apiFullRuleset) toRuleset(names map[string]string) Ruleset {
	out := Ruleset{ID: rs.ID, Name: rs.Name, Phase: rs.Phase, Rules: []Rule{}}
	for _, r := range rs.Rules {
		ru := Rule{ID: r.ID, Ref: r.Ref, Phase: rs.Phase, Description: r.Description, Expression: r.Expression,
			Action: r.Action, Enabled: r.Enabled == nil || *r.Enabled}
		if r.Action == "execute" {
			ru.Executes = str(r.ActionParameters["id"])
		}
		ru.Params = summariseParams(r.Action, r.ActionParameters, r.Ratelimit, names)
		out.Rules = append(out.Rules, ru)
	}
	return out
}

// rulesetName names a ruleset id from the zone's listing or the well-known set.
func rulesetName(id string, names map[string]string) string {
	if n := names[id]; n != "" {
		return n
	}
	if n := managedRulesetNames[id]; n != "" {
		return n
	}
	return id
}

// summariseParams describes a rule's action parameters in one line.
func summariseParams(action string, ap, rl map[string]any, names map[string]string) string {
	var parts []string
	switch action {
	case "execute":
		if id := str(ap["id"]); id != "" {
			parts = append(parts, "runs "+rulesetName(id, names))
		}
		if ov, ok := ap["overrides"].(map[string]any); ok {
			var bits []string
			if en, ok := ov["enabled"].(bool); ok && !en {
				bits = append(bits, "ruleset disabled")
			}
			if a := str(ov["action"]); a != "" {
				bits = append(bits, "action "+a)
			}
			if s := str(ov["sensitivity_level"]); s != "" {
				bits = append(bits, "sensitivity "+s)
			}
			if n := lenOf(ov["rules"]); n > 0 {
				bits = append(bits, fmt.Sprintf("%d rule override(s)", n))
			}
			if n := lenOf(ov["categories"]); n > 0 {
				bits = append(bits, fmt.Sprintf("%d category override(s)", n))
			}
			if len(bits) > 0 {
				parts = append(parts, "overrides: "+strings.Join(bits, ", "))
			}
		}
	case "skip":
		if str(ap["ruleset"]) == "current" {
			parts = append(parts, "skips the remaining custom rules")
		}
		for _, k := range []string{"phases", "products"} {
			if xs := strList(ap[k]); len(xs) > 0 {
				parts = append(parts, "skips "+k+": "+strings.Join(xs, ", "))
			}
		}
		if xs := strList(ap["rulesets"]); len(xs) > 0 {
			for i, x := range xs {
				xs[i] = rulesetName(x, names)
			}
			parts = append(parts, "skips rulesets: "+strings.Join(xs, ", "))
		}
		if m, ok := ap["rules"].(map[string]any); ok {
			n := 0
			for _, v := range m {
				n += lenOf(v)
			}
			parts = append(parts, fmt.Sprintf("skips %d managed rule(s)", n))
		}
	case "redirect":
		if fv, ok := ap["from_value"].(map[string]any); ok {
			t, _ := fv["target_url"].(map[string]any)
			target := firstNonEmptyStr(str(t["value"]), str(t["expression"]))
			parts = append(parts, strings.TrimSpace(str(fv["status_code"])+" → "+target))
		} else if fl, ok := ap["from_list"].(map[string]any); ok {
			parts = append(parts, "list "+str(fl["name"]))
		}
	default:
		parts = append(parts, flatParams(ap, "", 6)...)
	}
	if len(rl) > 0 {
		r := fmt.Sprintf("%s requests / %ss", str(rl["requests_per_period"]), str(rl["period"]))
		if s := str(rl["score_per_period"]); s != "" && str(rl["requests_per_period"]) == "" {
			r = fmt.Sprintf("score %s / %ss", s, str(rl["period"]))
		}
		if c := strList(rl["characteristics"]); len(c) > 0 {
			r += " per " + strings.Join(c, " + ")
		}
		if m := str(rl["mitigation_timeout"]); m != "" && m != "0" {
			r += ", mitigation " + m + "s"
		}
		parts = append(parts, r)
	}
	return clip(strings.Join(parts, " · "), 300)
}

// flatParams renders scalar leaves as key=value, at most n of them.
func flatParams(m map[string]any, prefix string, n int) []string {
	var out []string
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= n {
			break
		}
		name := k
		if prefix != "" {
			name = prefix + "." + k
		}
		switch v := m[k].(type) {
		case map[string]any:
			out = append(out, flatParams(v, name, n-len(out))...)
		case []any:
			if xs := strList(v); len(xs) > 0 {
				out = append(out, name+"="+strings.Join(xs, ","))
			} else if len(v) > 0 {
				out = append(out, fmt.Sprintf("%s[%d]", name, len(v)))
			}
		case nil:
		default:
			out = append(out, name+"="+str(v))
		}
	}
	return out
}

func lenOf(v any) int {
	switch x := v.(type) {
	case []any:
		return len(x)
	case map[string]any:
		return len(x)
	}
	return 0
}

func strList(v any) []string {
	xs, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, x := range xs {
		switch t := x.(type) {
		case string, float64, bool:
			out = append(out, str(t))
		}
	}
	return out
}

type apiPageRule struct {
	ID      string `json:"id"`
	Targets []struct {
		Constraint struct {
			Operator string `json:"operator"`
			Value    string `json:"value"`
		} `json:"constraint"`
	} `json:"targets"`
	Actions []struct {
		ID    string `json:"id"`
		Value any    `json:"value"`
	} `json:"actions"`
	Priority int    `json:"priority"`
	Status   string `json:"status"`
}

func (p apiPageRule) toPageRule() PageRule {
	out := PageRule{ID: p.ID, Priority: p.Priority, Status: p.Status, Actions: []string{}}
	var ts []string
	for _, t := range p.Targets {
		ts = append(ts, t.Constraint.Value)
	}
	out.Target = strings.Join(ts, ", ")
	for _, a := range p.Actions {
		switch v := a.Value.(type) {
		case nil:
			out.Actions = append(out.Actions, a.ID)
		case map[string]any:
			if a.ID == "forwarding_url" {
				out.Actions = append(out.Actions, fmt.Sprintf("forwarding_url %s → %s", str(v["status_code"]), str(v["url"])))
			} else {
				out.Actions = append(out.Actions, a.ID+" "+strings.Join(flatParams(v, "", 4), " "))
			}
		default:
			out.Actions = append(out.Actions, a.ID+"="+settingString(v))
		}
	}
	return out
}

type apiLoadBalancer struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Enabled        *bool    `json:"enabled"`
	Proxied        bool     `json:"proxied"`
	SteeringPolicy string   `json:"steering_policy"`
	DefaultPools   []string `json:"default_pools"`
	FallbackPool   string   `json:"fallback_pool"`
}

type apiPool struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Enabled        *bool  `json:"enabled"`
	Healthy        *bool  `json:"healthy"`
	Monitor        string `json:"monitor"`
	MinimumOrigins int    `json:"minimum_origins"`
	Origins        []struct {
		Name    string   `json:"name"`
		Address string   `json:"address"`
		Enabled *bool    `json:"enabled"`
		Weight  *float64 `json:"weight"`
		Healthy *bool    `json:"healthy"`
	} `json:"origins"`
}

func (p apiPool) toPool() LBPool {
	out := LBPool{ID: p.ID, Name: p.Name, Enabled: p.Enabled == nil || *p.Enabled, Monitor: p.Monitor, MinOrigs: p.MinimumOrigins, Health: "unknown"}
	if !out.Enabled {
		out.Health = "disabled"
	} else if p.Healthy != nil {
		out.Health = map[bool]string{true: "healthy", false: "unhealthy"}[*p.Healthy]
	}
	for _, o := range p.Origins {
		lo := LBOrigin{Name: o.Name, Address: o.Address, Enabled: o.Enabled == nil || *o.Enabled, Healthy: o.Healthy}
		if o.Weight != nil {
			lo.Weight = *o.Weight
		}
		out.Origins = append(out.Origins, lo)
	}
	return out
}

type apiPoolHealth struct {
	PoolID    string `json:"pool_id"`
	PopHealth map[string]struct {
		Healthy *bool `json:"healthy"`
		Origins []map[string]struct {
			Healthy       *bool  `json:"healthy"`
			FailureReason string `json:"failure_reason"`
		} `json:"origins"`
	} `json:"pop_health"`
}

type apiTunnel struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	TunType         string     `json:"tun_type"`
	Status          string     `json:"status"`
	ConnsActiveAt   *time.Time `json:"conns_active_at"`
	ConnsInactiveAt *time.Time `json:"conns_inactive_at"`
	Connections     []struct {
		ColoName           string `json:"colo_name"`
		ClientVersion      string `json:"client_version"`
		IsPendingReconnect bool   `json:"is_pending_reconnect"`
	} `json:"connections"`
}

func (t apiTunnel) toTunnel() Tunnel {
	out := Tunnel{ID: t.ID, Name: t.Name, Type: t.TunType, Status: t.Status, ActiveAt: t.ConnsActiveAt, InactiveAt: t.ConnsInactiveAt}
	colos, vers := map[string]bool{}, map[string]bool{}
	for _, c := range t.Connections {
		if c.IsPendingReconnect {
			continue
		}
		out.Connections++
		if c.ColoName != "" && !colos[c.ColoName] {
			colos[c.ColoName] = true
			out.Colos = append(out.Colos, c.ColoName)
		}
		if c.ClientVersion != "" && !vers[c.ClientVersion] {
			vers[c.ClientVersion] = true
			out.Versions = append(out.Versions, c.ClientVersion)
		}
	}
	sort.Strings(out.Colos)
	sort.Strings(out.Versions)
	return out
}

type apiCertPack struct {
	ID                   string   `json:"id"`
	Type                 string   `json:"type"`
	Status               string   `json:"status"`
	Hosts                []string `json:"hosts"`
	CertificateAuthority string   `json:"certificate_authority"`
	ValidationMethod     string   `json:"validation_method"`
	Certificates         []struct {
		ExpiresOn string `json:"expires_on"`
		Status    string `json:"status"`
	} `json:"certificates"`
	ValidationErrors []struct {
		Message string `json:"message"`
	} `json:"validation_errors"`
}

func (p apiCertPack) toCertPack() CertPack {
	out := CertPack{ID: p.ID, Type: p.Type, Status: p.Status, Hosts: p.Hosts, CA: p.CertificateAuthority, ValidationMethod: p.ValidationMethod}
	if out.Hosts == nil {
		out.Hosts = []string{}
	}
	for _, c := range p.Certificates {
		if t, ok := parseTime(c.ExpiresOn); ok && (out.ExpiresOn == nil || t.Before(*out.ExpiresOn)) {
			tt := t.UTC()
			out.ExpiresOn = &tt
		}
	}
	for _, e := range p.ValidationErrors {
		if e.Message != "" {
			out.ValidationErrors = append(out.ValidationErrors, e.Message)
		}
	}
	return out
}

type apiCustomHostname struct {
	ID                 string   `json:"id"`
	Hostname           string   `json:"hostname"`
	Status             string   `json:"status"`
	CreatedAt          string   `json:"created_at"`
	CustomOriginServer string   `json:"custom_origin_server"`
	VerificationErrors []string `json:"verification_errors"`
	SSL                *struct {
		Status           string `json:"status"`
		Method           string `json:"method"`
		ValidationErrors []struct {
			Message string `json:"message"`
		} `json:"validation_errors"`
	} `json:"ssl"`
}

func (c apiCustomHostname) toCustomHostname() CustomHostname {
	out := CustomHostname{ID: c.ID, Hostname: c.Hostname, Status: c.Status, CreatedAt: c.CreatedAt, OriginHost: c.CustomOriginServer}
	if c.SSL != nil {
		out.SSLStatus, out.SSLMethod = c.SSL.Status, c.SSL.Method
		for _, e := range c.SSL.ValidationErrors {
			if e.Message != "" {
				out.Errors = append(out.Errors, e.Message)
			}
		}
	}
	out.Errors = append(out.Errors, c.VerificationErrors...)
	return out
}

type apiDNSSEC struct {
	Status     string `json:"status"`
	Algorithm  any    `json:"algorithm"`
	KeyTag     int    `json:"key_tag"`
	DS         string `json:"ds"`
	ModifiedOn string `json:"modified_on"`
}
