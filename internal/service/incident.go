package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// Cloudflare incident tools: Ray lookups with options (audit-log window,
// request-tracer simulation), batch Ray lookups, "what changed recently"
// from the account audit log, and request-tracer simulations.

// RayOptions are a Ray lookup's settings beyond the customer.
type RayOptions struct {
	RayID              string `json:"rayId"`
	Zone               string `json:"zone,omitempty"`
	Hours              int    `json:"hours,omitempty"`              // analytics lookback; default 168
	Simulate           bool   `json:"simulate,omitempty"`           // replay the request through the request tracer when no log names the rule
	ChangesBeforeHours int    `json:"changesBeforeHours,omitempty"` // audit log window before the request; 0 = 24, < 0 = skip the audit log
	ChangesAfterHours  int    `json:"changesAfterHours,omitempty"`  // and after it; 0 = 1
}

const (
	rayBatchConcurrency = 3
	maxChangesWindow    = 90 * 24 * time.Hour
)

// snapZones lists a snapshot's zones in the form Ray lookups resolve against.
func snapZones(snap *cfcli.Snapshot) []cfcli.RayZone {
	if snap == nil {
		return nil
	}
	out := make([]cfcli.RayZone, 0, len(snap.Zones))
	for _, z := range snap.Zones {
		out = append(out, cfcli.RayZone{ID: z.ID, Name: z.Name, Plan: z.Plan, AccountID: snap.AccountID})
	}
	return out
}

// raySpec builds the lookup for a customer: its profile, account, working
// directory and pulled zones; the zone defaults to the customer's only zone.
func (s *Service) raySpec(c *store.Customer, o RayOptions) (cfcli.RaySpec, error) {
	spec := cfcli.RaySpec{
		Options: cfcli.Options{Profile: c.CFProfile, AccountID: c.AccountID, Dir: s.cfDir(c.ID), Timeout: 90 * time.Second},
		RayID:   o.RayID, Zone: strings.TrimSpace(o.Zone), Hours: o.Hours,
	}
	switch {
	case o.ChangesBeforeHours < 0:
		spec.NoChanges = true
	case o.ChangesBeforeHours > 0:
		spec.ChangesBefore = time.Duration(o.ChangesBeforeHours) * time.Hour
	}
	if o.ChangesAfterHours > 0 {
		spec.ChangesAfter = time.Duration(o.ChangesAfterHours) * time.Hour
	}
	if snap, _ := s.CFData(c.ID); snap != nil {
		spec.Zones = snapZones(snap)
	}
	if spec.Zone == "" && c.AccountID == "" {
		switch {
		case len(c.Zones) == 1:
			spec.Zone = c.Zones[0]
		case len(spec.Zones) == 1:
			spec.Zone = spec.Zones[0].ID
		default:
			return spec, fmt.Errorf("zone is required: customer %s has %d zones and no account id to search them all", c.ID, len(spec.Zones))
		}
	}
	return spec, nil
}

// CFRayWith looks a Ray ID up (see CFRay) with options: the audit-log window
// around the request, and an optional request-tracer simulation when
// analytics found the request but no log names the rule.
func (s *Service) CFRayWith(ctx context.Context, customerID string, o RayOptions) (*RayRunResult, error) {
	if _, _, err := cfcli.ParseRayID(o.RayID); err != nil {
		return nil, err
	}
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	spec, err := s.raySpec(c, o)
	if err != nil {
		return nil, err
	}
	res := r.RayLookup(ctx, spec)
	if o.Simulate && cfcli.ShouldSimulate(res) {
		cfcli.ApplySimulation(res, s.simulateRay(ctx, r, c, spec, res))
	}
	return &RayRunResult{HistoryID: s.saveRay(c, res, spec.Zone), Result: res}, nil
}

// CFRayWaitWith is CFRayWait with options.
//
// While retrying, each attempt skips the account audit log; it is read once,
// for the attempt that is returned, instead of once per retry.
func (s *Service) CFRayWaitWith(ctx context.Context, customerID string, o RayOptions, wait time.Duration) (*RayRunResult, error) {
	if wait <= 0 {
		return s.CFRayWith(ctx, customerID, o)
	}
	deadline := time.Now().Add(wait)
	wantChanges := o.ChangesBeforeHours >= 0
	attempt := o
	if wantChanges {
		attempt.ChangesBeforeHours = -1
	}
	prev := ""
	for {
		run, err := s.CFRayWith(ctx, customerID, attempt)
		if err != nil {
			return nil, err
		}
		if prev != "" && run.HistoryID != "" && run.HistoryID != prev {
			_ = s.Store.Delete(prev)
		}
		if run.Result.Verdict.Outcome != "not_found" || time.Now().Add(RayRetryEvery).After(deadline) {
			if wantChanges {
				s.addRayChanges(ctx, customerID, o, run)
			}
			return run, nil
		}
		prev = run.HistoryID
		select {
		case <-ctx.Done():
			return run, nil
		case <-time.After(RayRetryEvery):
		}
	}
}

// addRayChanges reads the audit log for a finished lookup and re-saves its
// history entry so the summary mentions the changes.
func (s *Service) addRayChanges(ctx context.Context, customerID string, o RayOptions, run *RayRunResult) {
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return
	}
	r, err := cfcli.Find()
	if err != nil {
		return
	}
	spec, err := s.raySpec(c, o)
	if err != nil {
		return
	}
	r.AddRayChanges(ctx, spec, run.Result)
	if run.Result.Changes == nil {
		return
	}
	if run.HistoryID != "" {
		_ = s.Store.Delete(run.HistoryID)
	}
	run.HistoryID = s.saveRay(c, run.Result, spec.Zone)
}

// simulateRay replays a looked-up request through the request tracer,
// restricted to the zone that served it.
func (s *Service) simulateRay(ctx context.Context, r *cfcli.Runner, c *store.Customer, spec cfcli.RaySpec, res *cfcli.RayResult) *cfcli.TraceResult {
	req, _ := cfcli.RayTraceRequest(res)
	o := spec.Options
	o.AccountID = firstNonEmpty(res.Zone.AccountID, c.AccountID)
	if o.AccountID == "" {
		o.AccountID = s.cfAccount(ctx, r, c)
	}
	var zones []string
	if res.Zone.Name != "" {
		zones = []string{res.Zone.Name}
	}
	return r.Trace(ctx, cfcli.TraceSpec{Options: o, Request: req, Zones: zones})
}

// saveRay records one Ray lookup.
func (s *Service) saveRay(c *store.Customer, res *cfcli.RayResult, zone string) string {
	st := "ok"
	switch {
	case res.Error != "" || res.Verdict.Level == "bad":
		st = "bad"
	case res.Verdict.Level == "warn":
		st = "warn"
	}
	title := "Ray " + res.RayID
	if res.Zone.Name != "" {
		title += " · " + res.Zone.Name
	}
	summary := raySummary(res)
	if sim := res.Simulation; sim != nil && sim.Error == "" {
		summary += " · simulation: " + strings.ReplaceAll(sim.Outcome, "_", " ")
	}
	if ch := res.Changes; ch != nil && len(ch.Entries) > 0 {
		summary += fmt.Sprintf(" · %d change(s) in the audit log", len(ch.Entries))
	}
	e := store.Entry{Kind: "ray", Title: title, Target: firstNonEmpty(res.Zone.Name, res.Zone.ID, zone), Customer: c.ID, Status: st, Summary: summary}
	return s.save(e, res)
}

// RayBatchRun is a batch Ray lookup plus its summary history id. Each ray
// also has its own history entry (rows[].historyId).
type RayBatchRun struct {
	HistoryID string          `json:"historyId,omitempty"`
	Result    *cfcli.RayBatch `json:"result"`
}

// CFRayBatch looks up several Ray IDs (at most cfcli.MaxRayBatch, three at a
// time), resolving the zone once for the batch and sharing zones found along
// the way. ids may hold several IDs each (comma, space or newline
// separated). Each ray is recorded on its own, plus a summary entry. The
// audit log and simulations are skipped per ray; use CFChanges for the window.
func (s *Service) CFRayBatch(ctx context.Context, customerID string, o RayOptions, ids []string) (*RayBatchRun, error) {
	valid, invalid := cfcli.ParseRayList(strings.Join(ids, "\n"))
	switch {
	case len(valid) == 0 && len(invalid) > 0:
		return nil, fmt.Errorf("no valid Ray IDs (not Ray IDs: %s)", strings.Join(invalid, ", "))
	case len(valid) == 0:
		return nil, errors.New("no Ray IDs given")
	case len(valid) > cfcli.MaxRayBatch:
		return nil, fmt.Errorf("at most %d Ray IDs per batch (got %d)", cfcli.MaxRayBatch, len(valid))
	}
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	o.RayID = valid[0]
	spec, err := s.raySpec(c, o)
	if err != nil {
		return nil, err
	}
	spec.NoChanges = true
	batch := &cfcli.RayBatch{Invalid: invalid, StartedAt: time.Now()}
	if spec.Zone != "" {
		z, err := r.ResolveZone(ctx, spec.Options, spec.Zone, spec.Zones)
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", spec.Zone, err)
		}
		spec.Zone = z.ID
		spec.Zones = append([]cfcli.RayZone{*z}, spec.Zones...)
		batch.Zone = firstNonEmpty(z.Name, z.ID)
	}
	var (
		mu    sync.Mutex
		known = spec.Zones
		wg    sync.WaitGroup
		sem   = make(chan struct{}, rayBatchConcurrency)
		rows  = make([]cfcli.RayBatchRow, len(valid))
	)
	for i, id := range valid {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := ctx.Err(); err != nil {
				rows[i] = cfcli.RayBatchRow{Input: id, Outcome: "error", Level: "bad", Verdict: "Cancelled", Error: err.Error()}
				return
			}
			sp := spec
			sp.RayID = id
			mu.Lock()
			sp.Zones = append([]cfcli.RayZone(nil), known...)
			mu.Unlock()
			res := r.RayLookup(ctx, sp)
			if res.Zone.ID != "" {
				mu.Lock()
				if !hasZone(known, res.Zone.ID) {
					known = append(known, res.Zone)
				}
				mu.Unlock()
			}
			row := cfcli.BatchRow(res)
			row.HistoryID = s.saveRay(c, res, sp.Zone)
			rows[i] = row
		}()
	}
	wg.Wait()
	batch.Rows = rows
	batch.Tally()
	batch.DurationMs = float64(time.Since(batch.StartedAt).Microseconds()) / 1000
	st := "ok"
	for _, row := range rows {
		if row.Level == "bad" {
			st = "bad"
			break
		}
		if row.Level == "warn" {
			st = "warn"
		}
	}
	title := fmt.Sprintf("Ray batch · %d rays", len(rows))
	if batch.Zone != "" {
		title += " · " + batch.Zone
	}
	e := store.Entry{Kind: "raybatch", Title: title, Target: batch.Zone, Customer: c.ID, Status: st, Summary: batch.Summary()}
	return &RayBatchRun{HistoryID: s.save(e, batch), Result: batch}, nil
}

func hasZone(zs []cfcli.RayZone, id string) bool {
	for _, z := range zs {
		if strings.EqualFold(z.ID, id) {
			return true
		}
	}
	return false
}

// cfAccount picks the account for account-level calls when the customer has
// none set: the pulled snapshot's, else the only account the profile sees.
func (s *Service) cfAccount(ctx context.Context, r *cfcli.Runner, c *store.Customer) string {
	if c.AccountID != "" {
		return c.AccountID
	}
	if snap, _ := s.CFData(c.ID); snap != nil && snap.AccountID != "" {
		return snap.AccountID
	}
	as, err := r.Accounts(ctx, cfcli.Options{Profile: c.CFProfile, Dir: s.cfDir(c.ID), Timeout: 30 * time.Second})
	if err == nil && len(as) == 1 {
		return as[0].ID
	}
	return ""
}

// ChangesRunResult is an audit log read plus its history id.
type ChangesRunResult struct {
	HistoryID string               `json:"historyId,omitempty"`
	Result    *cfcli.ChangesResult `json:"result"`
}

// CFChanges reads what changed recently in a customer's account (the
// account audit log, newest first), optionally for one zone (name, id or a
// hostname in it). since is how far back to look (default 24h, max 90 days).
func (s *Service) CFChanges(ctx context.Context, customerID, zone string, since time.Duration, limit int) (*ChangesRunResult, error) {
	if since <= 0 {
		since = 24 * time.Hour
	}
	if since > maxChangesWindow {
		return nil, fmt.Errorf("look back at most %d days", int(maxChangesWindow.Hours()/24))
	}
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	o := cfcli.Options{Profile: c.CFProfile, AccountID: c.AccountID, Dir: s.cfDir(c.ID), Timeout: 90 * time.Second}
	snap, _ := s.CFData(c.ID)
	now := time.Now()
	spec := cfcli.ChangesSpec{Since: now.Add(-since), Until: now, Limit: limit}
	acct := c.AccountID
	if zone = strings.TrimSpace(zone); zone != "" {
		z, err := r.ResolveZone(ctx, o, zone, snapZones(snap))
		if err != nil {
			return nil, err
		}
		spec.ZoneID, spec.ZoneName = z.ID, z.Name
		acct = firstNonEmpty(acct, z.AccountID)
	}
	if acct == "" {
		acct = s.cfAccount(ctx, r, c)
	}
	o.AccountID = acct
	spec.Options = o
	res := r.AuditChanges(ctx, spec)
	target := firstNonEmpty(res.Zone, res.ZoneID, c.Name)
	e := store.Entry{Kind: "cfchanges", Title: "Changes · " + target, Target: target, Customer: c.ID, Status: changesStatus(res), Summary: changesSummary(res, since)}
	return &ChangesRunResult{HistoryID: s.save(e, res), Result: res}, nil
}

func changesStatus(r *cfcli.ChangesResult) string {
	switch {
	case r.Source != nil && r.Source.Status == "unavailable", r.Source != nil && r.Source.Status == "skipped":
		return "warn"
	case r.Error != "":
		return "bad"
	}
	for _, e := range r.Entries {
		if e.Security {
			return "warn"
		}
	}
	return "ok"
}

func changesSummary(r *cfcli.ChangesResult, since time.Duration) string {
	if r.Error != "" {
		return r.Error
	}
	span := fmt.Sprintf("last %s", humanSpan(since))
	if len(r.Entries) == 0 {
		return "no changes · " + span
	}
	parts := []string{fmt.Sprintf("%d change(s) · %s", len(r.Entries), span)}
	sec := 0
	actors := map[string]bool{}
	var who []string
	for _, e := range r.Entries {
		if e.Security {
			sec++
		}
		if a := firstNonEmpty(e.ActorEmail, e.TokenName, e.ActorType); a != "" && !actors[a] && len(who) < 3 {
			actors[a] = true
			who = append(who, a)
		}
	}
	if sec > 0 {
		parts = append(parts, fmt.Sprintf("%d security", sec))
	}
	if len(who) > 0 {
		parts = append(parts, "by "+strings.Join(who, ", "))
	}
	if r.API == "v1" {
		parts = append(parts, "legacy audit log")
	}
	return strings.Join(parts, " · ")
}

func humanSpan(d time.Duration) string {
	if d >= 48*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return d.String()
}

// TraceRunResult is a request-tracer simulation plus its history id.
type TraceRunResult struct {
	HistoryID string             `json:"historyId,omitempty"`
	Result    *cfcli.TraceResult `json:"result"`
}

// CFRequestTrace simulates a request through the current configuration of
// one of the customer's zones with Cloudflare's request tracer (Cloudflare
// Trace). The URL's host must be in the customer's zones; nothing reaches
// the origin and no configuration changes. Invalid requests are refused
// before anything runs.
func (s *Service) CFRequestTrace(ctx context.Context, customerID string, req cfcli.TraceRequest) (*TraceRunResult, error) {
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	o := cfcli.Options{Profile: c.CFProfile, AccountID: c.AccountID, Dir: s.cfDir(c.ID), Timeout: 60 * time.Second}
	snap, _ := s.CFData(c.ID)
	zones, acct := s.traceScope(ctx, r, o, c, snap, cfcli.TraceHost(req.URL))
	if _, err := cfcli.CheckTraceRequest(req, zones); err != nil {
		return nil, err
	}
	o.AccountID = acct
	res := r.Trace(ctx, cfcli.TraceSpec{Options: o, Request: req, Zones: zones})
	st := "ok"
	switch {
	case res.Error != "" || res.Level == "bad":
		st = "bad"
	case res.Level == "warn":
		st = "warn"
	}
	summary := res.Title
	if res.Error == "" {
		summary += fmt.Sprintf(" · %d matched rule(s) · simulation (current config)", len(res.Matched))
	} else {
		summary = res.Error
	}
	e := store.Entry{Kind: "cftrace", Title: "Simulate " + res.Request.Method + " " + res.Request.URL, Target: res.Request.URL, Customer: c.ID, Status: st, Summary: summary}
	return &TraceRunResult{HistoryID: s.save(e, res), Result: res}, nil
}

// traceScope returns the zones a simulation may target (the customer's
// pulled and configured zones, plus the host's zone if the customer's
// profile can see it) and the account to run it in.
func (s *Service) traceScope(ctx context.Context, r *cfcli.Runner, o cfcli.Options, c *store.Customer, snap *cfcli.Snapshot, host string) ([]string, string) {
	zones := zoneNames(c, snap)
	acct := c.AccountID
	if acct == "" && snap != nil {
		acct = snap.AccountID
	}
	inKnown := hostInZones(host, zones)
	if host != "" && (!inKnown || acct == "") {
		z, err := r.ResolveZone(ctx, o, host, nil)
		if err == nil && (c.AccountID == "" || z.AccountID == "" || strings.EqualFold(z.AccountID, c.AccountID)) {
			if !inKnown && z.Name != "" {
				zones = append(zones, z.Name)
			}
			acct = firstNonEmpty(acct, z.AccountID)
		}
	}
	if acct == "" {
		acct = s.cfAccount(ctx, r, c)
	}
	return zones, acct
}

// zoneNames lists a customer's zone names: pulled, then configured (ids skipped).
func zoneNames(c *store.Customer, snap *cfcli.Snapshot) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n != "" && strings.Contains(n, ".") && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if snap != nil {
		for _, z := range snap.Zones {
			add(z.Name)
		}
	}
	for _, z := range c.Zones {
		add(z)
	}
	return out
}

func hostInZones(host string, zones []string) bool {
	for _, z := range zones {
		if host != "" && (host == z || strings.HasSuffix(host, "."+z)) {
			return true
		}
	}
	return false
}
