package cfcli

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Snapshot is what a pull read from Cloudflare for one customer.
type Snapshot struct {
	PulledAt   time.Time `json:"pulledAt"`
	DurationMs float64   `json:"durationMs"`
	Profile    string    `json:"profile,omitempty"`
	AccountID  string    `json:"accountId,omitempty"`
	CLIVersion string    `json:"cliVersion,omitempty"`
	Zones      []Zone    `json:"zones"`
	Errors     []string  `json:"errors,omitempty"`

	Full     bool            `json:"full,omitempty"`     // a full config pull (PullSpec.Full)
	Accounts []AccountConfig `json:"accounts,omitempty"` // full pull: Tunnels, LB pools, Bulk Redirects
}

// Zone is one zone with its DNS records and the settings that matter for
// origin protection.
type Zone struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Status      string            `json:"status,omitempty"`
	Type        string            `json:"type,omitempty"`
	Paused      bool              `json:"paused,omitempty"`
	Plan        string            `json:"plan,omitempty"`
	NameServers []string          `json:"nameServers,omitempty"`
	Records     []Record          `json:"records"`
	Settings    map[string]string `json:"settings,omitempty"`
	AOP         *bool             `json:"aop,omitempty"` // zone-level Authenticated Origin Pulls
	Errors      []string          `json:"errors,omitempty"`
	AccountID   string            `json:"accountId,omitempty"`
	Config      *ZoneConfig       `json:"config,omitempty"` // full pull only
}

// Record is a DNS record. For proxied A/AAAA records Content is the origin
// address Cloudflare connects to, which the public never sees in DNS.
type Record struct {
	ID        string   `json:"id"`
	Type      string   `json:"type"`
	Name      string   `json:"name"`
	Content   string   `json:"content"`
	Proxied   bool     `json:"proxied"`
	Proxiable bool     `json:"proxiable,omitempty"`
	TTL       int      `json:"ttl,omitempty"`
	Priority  *int     `json:"priority,omitempty"`
	Comment   string   `json:"comment,omitempty"`
	Tags      []string `json:"tags,omitempty"`
}

// ZoneSettings are the zone settings read on each pull.
var ZoneSettings = []string{"ssl", "min_tls_version", "always_use_https", "tls_1_3", "security_level"}

// PullSpec says what to read.
type PullSpec struct {
	Options
	Zones    []string // zone names; empty = all zones visible to the profile/account
	Settings bool     // also read zone settings and Authenticated Origin Pulls
	Full     bool     // also read rules, certificates, LB, Tunnels… (pull_extra.go); implies Settings
}

type apiZone struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Type        string   `json:"type"`
	Paused      bool     `json:"paused"`
	NameServers []string `json:"name_servers"`
	Plan        struct {
		Name string `json:"name"`
	} `json:"plan"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

// Pull reads zones, DNS records and (optionally) settings. Partial failures
// are recorded in Errors rather than aborting the pull.
func (r *Runner) Pull(ctx context.Context, spec PullSpec) *Snapshot {
	t0 := time.Now()
	snap := &Snapshot{PulledAt: t0, Profile: spec.Profile, AccountID: spec.AccountID, Zones: []Zone{}}
	snap.CLIVersion = r.Version(ctx)

	zones, errs := r.listZones(ctx, spec)
	snap.Errors = append(snap.Errors, errs...)

	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	out := make([]Zone, len(zones))
	for i, z := range zones {
		out[i] = Zone{ID: z.ID, Name: z.Name, Status: z.Status, Type: z.Type, Paused: z.Paused, Plan: z.Plan.Name, NameServers: z.NameServers, Records: []Record{}, AccountID: z.Account.ID}
		zi := &out[i]
		var mu sync.Mutex
		addErr := func(e error) {
			mu.Lock()
			zi.Errors = append(zi.Errors, e.Error())
			mu.Unlock()
		}
		run := func(f func()) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				f()
			}()
		}
		run(func() {
			recs, err := r.dnsRecords(ctx, spec.Options, z.ID)
			if err != nil {
				addErr(err)
			}
			mu.Lock()
			zi.Records = recs
			mu.Unlock()
		})
		if !spec.Settings && !spec.Full {
			continue
		}
		for _, sid := range ZoneSettings {
			run(func() {
				var v struct {
					Value any `json:"value"`
				}
				if err := r.getJSON(ctx, spec.Options, &v, "zones", "settings", "get", sid, "--zone", z.ID); err != nil {
					addErr(err)
					return
				}
				mu.Lock()
				if zi.Settings == nil {
					zi.Settings = map[string]string{}
				}
				zi.Settings[sid] = settingString(v.Value)
				mu.Unlock()
			})
		}
		run(func() {
			aop, err := r.zoneAOP(ctx, spec.Options, z.ID)
			if err != nil {
				addErr(err)
				return
			}
			mu.Lock()
			zi.AOP = aop
			mu.Unlock()
		})
	}
	wg.Wait()
	for i := range out {
		sort.Slice(out[i].Records, func(a, b int) bool {
			ra, rb := out[i].Records[a], out[i].Records[b]
			if ra.Name != rb.Name {
				return ra.Name < rb.Name
			}
			return ra.Type < rb.Type
		})
		sort.Strings(out[i].Errors)
	}
	if spec.Full {
		snap.Full = true
		snap.Accounts = pullConfig(ctx, r, spec, out)
	}
	snap.Zones = out
	snap.DurationMs = float64(time.Since(t0).Microseconds()) / 1000
	return snap
}

// aopCommands read GET /zones/{id}/origin_tls_client_auth/settings
// ({"enabled": bool}), newest cf first: 1.0 nests the command under `ssl`,
// while 0.15 had it at the top level (hidden from --help).
var aopCommands = [][]string{
	{"ssl", "origin-tls-client-auth", "settings", "get"},
	{"origin-tls-client-auth", "settings", "get"},
}

// zoneAOP reads zone-level Authenticated Origin Pulls. An older command form
// is tried only when cf doesn't recognise the newer one; the first error is
// reported if none work.
func (r *Runner) zoneAOP(ctx context.Context, o Options, zoneID string) (*bool, error) {
	var first error
	for _, cmd := range aopCommands {
		var v struct {
			Enabled *bool `json:"enabled"`
		}
		err := r.getJSON(ctx, o, &v, append(append([]string{}, cmd...), "--zone", zoneID)...)
		if err == nil {
			return v.Enabled, nil
		}
		if first == nil {
			first = err
		}
		if !isUnknownCommand(err) {
			break
		}
	}
	return nil, first
}

func isUnknownCommand(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "unknown command") || strings.Contains(m, "unknown or incomplete command")
}

func settingString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func (r *Runner) listZones(ctx context.Context, spec PullSpec) ([]apiZone, []string) {
	var errs []string
	base := []string{"zones", "list", "--per-page", "50"}
	if spec.AccountID != "" {
		base = append(base, "--account-id", spec.AccountID)
	}
	if len(spec.Zones) > 0 {
		var out []apiZone
		for _, name := range spec.Zones {
			var batch []apiZone
			if err := r.getJSON(ctx, spec.Options, &batch, append(append([]string{}, base...), "--name", name)...); err != nil {
				errs = append(errs, err.Error())
				continue
			}
			found := false
			for _, z := range batch {
				if strings.EqualFold(z.Name, name) {
					out = append(out, z)
					found = true
				}
			}
			if !found {
				errs = append(errs, fmt.Sprintf("zone %s not found for this profile/account", name))
			}
		}
		return out, errs
	}
	var out []apiZone
	for page := 1; page <= 40; page++ {
		var batch []apiZone
		if err := r.getJSON(ctx, spec.Options, &batch, append(append([]string{}, base...), "--page", fmt.Sprint(page))...); err != nil {
			errs = append(errs, err.Error())
			break
		}
		out = append(out, batch...)
		if len(batch) < 50 {
			break
		}
	}
	return out, errs
}

func (r *Runner) dnsRecords(ctx context.Context, o Options, zoneID string) ([]Record, error) {
	const per = 1000
	all := []Record{}
	for page := 1; page <= 50; page++ {
		var batch []Record
		if err := r.getJSON(ctx, o, &batch, "dns", "records", "list", "--zone", zoneID, "--per-page", fmt.Sprint(per), "--page", fmt.Sprint(page)); err != nil {
			return all, err
		}
		all = append(all, batch...)
		if len(batch) < per {
			break
		}
	}
	return all, nil
}
