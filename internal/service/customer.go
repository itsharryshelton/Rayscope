package service

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/nmap"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// cfDir is the per-customer working directory for cf CLI calls, so cf's own
// project account cache and any stray .env stay isolated per customer.
func (s *Service) cfDir(id string) string {
	return strings.Join([]string{s.Store.Dir, "customers", id + ".cfhome"}, string('/'))
}

// CFStatus reports whether the cf CLI is installed and its version.
type CFStatus struct {
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

// CFStatus locates the cf CLI.
func (s *Service) CFStatus(ctx context.Context) CFStatus {
	r, err := cfcli.Find()
	if err != nil {
		return CFStatus{Error: err.Error()}
	}
	return CFStatus{Installed: true, Path: r.Path(), Version: r.Version(ctx)}
}

// CFProfiles lists cf auth profiles.
func (s *Service) CFProfiles(ctx context.Context) ([]cfcli.Profile, error) {
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	return r.Profiles(ctx)
}

// CFAccounts lists accounts visible to a profile.
func (s *Service) CFAccounts(ctx context.Context, profile string) ([]cfcli.Account, error) {
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	return r.Accounts(ctx, cfcli.Options{Profile: profile})
}

// PullResult is a refreshed snapshot plus the saved customer summary.
type PullResult struct {
	HistoryID string              `json:"historyId,omitempty"`
	Customer  *store.Customer     `json:"customer"`
	Snapshot  *cfcli.Snapshot     `json:"snapshot"`
	Diff      *cfcli.SnapshotDiff `json:"diff,omitempty"` // changes since the previous pull (nil on the first pull)
}

// CFPull refreshes a customer's Cloudflare snapshot and records a history entry.
func (s *Service) CFPull(ctx context.Context, customerID string, settings bool) (*PullResult, error) {
	return s.CFPullWith(ctx, customerID, PullOptions{Settings: settings})
}

// CFPullWith is CFPull with every option. The snapshot it replaces is kept
// (store.ArchiveCustomerData) and the result carries the diff against it.
func (s *Service) CFPullWith(ctx context.Context, customerID string, opt PullOptions) (*PullResult, error) {
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	r, err := cfcli.Find()
	if err != nil {
		return nil, err
	}
	snap := r.Pull(ctx, cfcli.PullSpec{
		Options:  cfcli.Options{Profile: c.CFProfile, AccountID: c.AccountID, Dir: s.cfDir(c.ID), Timeout: 120 * time.Second},
		Zones:    c.Zones,
		Settings: opt.Settings || opt.Full,
		Full:     opt.Full,
	})
	prev, _ := s.CFData(c.ID)
	if err := s.Store.ArchiveCustomerData(c.ID); err != nil {
		return nil, err
	}
	if err := s.Store.SaveCustomerData(c.ID, snap); err != nil {
		return nil, err
	}
	diff := pullDiff(prev, snap)
	now := time.Now()
	c.LastPull = &now
	proxied, origins := snap.Counts(edgeOf(c)...)
	c.Summary = fmt.Sprintf("%d zones · %d records · %d proxied · %d origin IPs", len(snap.Zones), snap.RecordCount(), proxied, origins)
	if len(snap.Errors) > 0 {
		c.Summary += fmt.Sprintf(" · %d errors", len(snap.Errors))
	}
	saved, err := s.Store.SaveCustomer(*c)
	if err != nil {
		return nil, err
	}
	st := "ok"
	if len(snap.Errors) > 0 {
		st = "warn"
	}
	title, summary := "CF pull · ", c.Summary
	if snap.Full {
		title = "CF full pull · "
	}
	if diff != nil {
		summary += " · since last pull: " + diff.Summary()
	}
	e := store.Entry{Kind: "cf", Title: title + c.Name, Target: c.Name, Customer: c.ID, Status: st, Summary: summary}
	id := s.save(e, snap)
	return &PullResult{HistoryID: id, Customer: saved, Snapshot: snap, Diff: diff}, nil
}

// CFGet runs an arbitrary read-only cf command for a customer (verified GET).
func (s *Service) CFGet(ctx context.Context, customerID string, args []string) (*cfcli.DryRun, []byte, error) {
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, nil, err
	}
	r, err := cfcli.Find()
	if err != nil {
		return nil, nil, err
	}
	out, dr, err := r.Get(ctx, cfcli.Options{Profile: c.CFProfile, AccountID: c.AccountID, Dir: s.cfDir(c.ID)}, args)
	return dr, out, err
}

// RayRunResult is a Ray ID lookup plus its history id.
type RayRunResult struct {
	HistoryID string           `json:"historyId,omitempty"`
	Result    *cfcli.RayResult `json:"result"`
}

// CFRay looks a Ray ID up in a customer's Cloudflare account through the cf
// CLI (analytics, logs, security events and the rules involved) and records
// it. zone may be a zone name, id or hostname; when empty, the customer's only
// zone is used, or with an account id every zone is searched. hours is the
// analytics lookback (default 7 days).
func (s *Service) CFRay(ctx context.Context, customerID, zone, rayID string, hours int) (*RayRunResult, error) {
	return s.CFRayWith(ctx, customerID, RayOptions{RayID: rayID, Zone: zone, Hours: hours}) // incident.go
}

// RayRetryEvery is how often CFRayWait looks again for a ray not yet in
// analytics.
var RayRetryEvery = 15 * time.Second

// CFRayWait runs CFRay and, while the ray is not found, repeats it every
// RayRetryEvery until wait has passed. Cloudflare analytics trails live
// traffic by roughly 30–90 seconds, so a Ray ID from a request made moments
// ago is not found at first. Superseded "not found" history entries are
// deleted, so only the last attempt is kept.
func (s *Service) CFRayWait(ctx context.Context, customerID, zone, rayID string, hours int, wait time.Duration) (*RayRunResult, error) {
	return s.CFRayWaitWith(ctx, customerID, RayOptions{RayID: rayID, Zone: zone, Hours: hours}, wait) // incident.go
}

func raySummary(r *cfcli.RayResult) string {
	if r.Error != "" {
		return r.Error
	}
	parts := []string{r.Verdict.Title}
	if q := r.Request; q != nil && q.Host != "" {
		parts = append(parts, strings.TrimSpace(q.Method+" "+q.Host+q.Path))
	}
	var found []string
	for _, src := range r.Sources {
		if src.Status == "found" && src.Key != "auditLogs" {
			found = append(found, src.Key)
		}
	}
	if len(found) > 0 {
		parts = append(parts, "found in "+strings.Join(found, ", "))
	}
	return strings.TrimSpace(strings.Join(parts, " · "))
}

// CFData returns the stored snapshot for a customer, or nil if none yet.
func (s *Service) CFData(customerID string) (*cfcli.Snapshot, error) {
	var snap cfcli.Snapshot
	ok, err := s.Store.LoadCustomerData(customerID, &snap)
	if err != nil || !ok {
		return nil, err
	}
	return &snap, nil
}

// NmapRun runs a port scan and records it.
func (s *Service) NmapRun(ctx context.Context, spec nmap.Spec) *NmapRunResult {
	spec.EdgePrefixes = s.defaultEdge(spec.EdgePrefixes) // BYOIP etc. count as Cloudflare edge
	res := nmap.Run(ctx, spec)
	st := flagStatus(res.Flags)
	if res.Error != "" {
		st = "bad"
	}
	e := store.Entry{Kind: "nmap", Title: "nmap " + strings.Join(spec.Targets, ", "), Target: firstTarget(spec.Targets), Status: st,
		Summary: nmapSummary(res)}
	return &NmapRunResult{HistoryID: s.save(e, res), Result: res}
}

// NmapRunResult is a scan plus its history id.
type NmapRunResult struct {
	HistoryID string       `json:"historyId,omitempty"`
	Result    *nmap.Result `json:"result"`
}

func nmapSummary(r *nmap.Result) string {
	if r.Error != "" {
		return r.Error
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("%d open", r.OpenPorts()))
	bad, warn := 0, 0
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			if p.State == "open" {
				switch p.Risk {
				case "bad":
					bad++
				case "warn":
					warn++
				}
			}
		}
	}
	if bad > 0 {
		parts = append(parts, fmt.Sprintf("%d high-risk", bad))
	}
	if warn > 0 {
		parts = append(parts, fmt.Sprintf("%d notable", warn))
	}
	parts = append(parts, fmt.Sprintf("%.0fms", r.DurationMs))
	return strings.Join(parts, " · ")
}

// ExposureRun runs an origin-exposure check and records it.
func (s *Service) ExposureRun(ctx context.Context, spec exposure.Spec) *ExposureRunResult {
	do := func(ctx context.Context, rs probe.RequestSpec) *probe.RequestResult {
		return s.Request(ctx, rs).Result // record each probe as its own history run too
	}
	spec.EdgePrefixes = s.defaultEdge(spec.EdgePrefixes) // BYOIP etc. count as Cloudflare edge
	res := exposure.Analyse(ctx, do, spec)
	st := flagStatus(res.Flags)
	if res.Error != "" {
		st = "bad"
	} else if res.Exposed {
		st = "bad"
	}
	summary := exposureSummary(res)
	e := store.Entry{Kind: "exposure", Title: "Exposure · " + res.Host, Target: res.Host, Status: st, Summary: summary}
	return &ExposureRunResult{HistoryID: s.save(e, res), Result: res}
}

// ExposureRunResult is an exposure check plus its history id.
type ExposureRunResult struct {
	HistoryID string           `json:"historyId,omitempty"`
	Result    *exposure.Result `json:"result"`
}

// exposureSummary is the one-line history summary. It reports what was
// actually observed per IP; "protected" only when every tested IP was
// established as protected, never because nothing answered from here.
func exposureSummary(r *exposure.Result) string {
	if r.Error != "" {
		return r.Error
	}
	c := r.Counts()
	if c.Tested == 0 {
		return "edge only · no origin IPs tested"
	}
	var head string
	switch {
	case c.Exposed > 0:
		head = "ORIGIN EXPOSED"
	case c.Reachable+c.Inconclusive > 0:
		head = "origin IP answers off-Cloudflare"
	case c.Protected == c.Tested:
		head = "origin protected"
	default:
		head = "no direct response on :443/:80"
	}
	var counts []string
	add := func(n int, label string) {
		if n > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", n, label))
		}
	}
	add(c.Exposed, "exposed")
	add(c.Reachable, "reachable on :80")
	add(c.Inconclusive, "inconclusive")
	add(c.Unreachable, "unreachable")
	add(c.Protected, "protected")
	parts := []string{head, strings.Join(counts, ", "), fmt.Sprintf("%d IP(s) tested", c.Tested)}
	if r.EdgeOriginError() {
		parts = append(parts, fmt.Sprintf("edge %d", r.EdgeStatus))
	}
	return strings.Join(parts, " · ")
}

func firstTarget(t []string) string {
	if len(t) > 0 {
		return t[0]
	}
	return ""
}
