package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// assignedNS returns the Cloudflare-assigned nameservers of the active
// customer's pulled zone that contains name (the longest matching zone), or
// nil when there's no active customer, no pull, or no such zone.
func (s *Service) assignedNS(name string) []string {
	if s.Store == nil {
		return nil
	}
	id := s.Store.ActiveCustomer()
	if id == "" {
		return nil
	}
	snap, _ := s.CFData(id)
	if snap == nil {
		return nil
	}
	return zoneNameServers(snap, probe.NormaliseDNSName(name))
}

func zoneNameServers(snap *cfcli.Snapshot, name string) []string {
	best := -1
	for i, z := range snap.Zones {
		zn := strings.ToLower(strings.TrimSuffix(z.Name, "."))
		if zn == "" || len(z.NameServers) == 0 || (name != zn && !strings.HasSuffix(name, "."+zn)) {
			continue
		}
		if best < 0 || len(zn) > len(snap.Zones[best].Name) {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return snap.Zones[best].NameServers
}

// checksStatus folds the DNS checks into a history status.
func checksStatus(st string, cs []probe.DNSCheck) string {
	for _, c := range cs {
		switch {
		case c.Level == "bad":
			return "bad"
		case c.Level == "warn" && st == "ok":
			st = "warn"
		}
	}
	return st
}

// checksSummary is the history summary part for the DNS checks: counts and
// the first problem's title.
func checksSummary(cs []probe.DNSCheck) string {
	if len(cs) == 0 {
		return ""
	}
	bad, warn := 0, 0
	first := ""
	for _, c := range cs {
		switch c.Level {
		case "bad":
			bad++
		case "warn":
			warn++
		default:
			continue
		}
		if first == "" || c.Level == "bad" && bad == 1 {
			first = c.Title
		}
	}
	if bad+warn == 0 {
		return fmt.Sprintf("%d checks OK", len(cs))
	}
	var counts []string
	if bad > 0 {
		counts = append(counts, fmt.Sprintf("%d bad", bad))
	}
	if warn > 0 {
		counts = append(counts, fmt.Sprintf("%d warn", warn))
	}
	return "checks: " + strings.Join(counts, ", ") + " — " + first
}

// TakeoverRequest selects the CNAME records to check for dangling targets.
type TakeoverRequest struct {
	Names        []string `json:"names,omitempty" jsonschema:"hostnames to check; each one's CNAME chain is looked up"`
	FromCustomer bool     `json:"fromCustomer,omitempty" jsonschema:"check every CNAME record in the active customer's pulled Cloudflare DNS (the default when no names are given)"`
	Customer     string   `json:"customer,omitempty" jsonschema:"customer id whose pulled DNS to check (instead of the active customer)"`
	Zones        []string `json:"zones,omitempty" jsonschema:"limit the customer's records to these zone names"`
	All          bool     `json:"all,omitempty" jsonschema:"resolve every CNAME target, not only those on takeover-prone platforms (DNS only, no HTTP for unknown platforms)"`
	NoHTTP       bool     `json:"noHttp,omitempty" jsonschema:"DNS only: skip the single HTTP GET per live candidate host used to match a platform's 'no such app/bucket' page"`
}

// TakeoverRun is a takeover check plus its history id.
type TakeoverRun struct {
	HistoryID string                `json:"historyId,omitempty"`
	Customer  string                `json:"customer,omitempty"`
	Result    *probe.TakeoverResult `json:"result"`
}

// DNSTakeover checks CNAME records for dangling targets on takeover-prone
// platforms: the customer's pulled DNS and/or explicit hostnames. Each target
// is resolved; a live target on a platform with a known "no such resource"
// page gets at most one GET per hostname. The run (not each GET) is recorded.
func (s *Service) DNSTakeover(ctx context.Context, req TakeoverRequest) (*TakeoverRun, error) {
	custID := strings.TrimSpace(req.Customer)
	if custID == "" && (req.FromCustomer || len(req.Names) == 0) {
		custID = s.Store.ActiveCustomer()
		if custID == "" {
			return nil, errors.New("no hostnames given and no active customer: pass names, or set an active customer with a Cloudflare pull")
		}
	}
	var recs []probe.TakeoverRecord
	label := ""
	if custID != "" {
		c, err := s.Store.GetCustomer(custID)
		if err != nil {
			return nil, err
		}
		snap, err := s.CFData(c.ID)
		if err != nil {
			return nil, err
		}
		if snap == nil {
			return nil, fmt.Errorf("customer %s has no Cloudflare pull yet: pull it first (Customers view, `customer pull`, or cf_pull)", c.ID)
		}
		cn := takeoverRecords(snap, req.Zones)
		if len(cn) == 0 && len(req.Names) == 0 {
			return nil, fmt.Errorf("customer %s's pulled DNS has no CNAME records%s", c.ID, zonesNote(req.Zones))
		}
		recs = append(recs, cn...)
		label = c.Name
	}
	var names []string
	for _, n := range req.Names {
		if n = probe.NormaliseDNSName(n); n != "" {
			recs = append(recs, probe.TakeoverRecord{Name: n})
			names = append(names, n)
		}
	}
	res := probe.CheckTakeover(ctx, probe.TakeoverSpec{Records: recs, All: req.All, NoHTTP: req.NoHTTP}, probe.Do)
	if label == "" {
		label = strings.Join(names, ", ")
		if len(label) > 80 {
			label = label[:77] + "…"
		}
	}
	e := store.Entry{Kind: "takeover", Title: "Takeover check · " + label, Target: firstNonEmpty(firstTarget(names), label),
		Customer: custID, Status: takeoverStatus(res), Summary: takeoverSummary(res)}
	return &TakeoverRun{HistoryID: s.save(e, res), Customer: custID, Result: res}, nil
}

func zonesNote(z []string) string {
	if len(z) == 0 {
		return ""
	}
	return " in " + strings.Join(z, ", ")
}

// takeoverRecords lists the snapshot's CNAME records, optionally only in zones.
func takeoverRecords(snap *cfcli.Snapshot, zones []string) []probe.TakeoverRecord {
	want := map[string]bool{}
	for _, z := range zones {
		want[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))] = true
	}
	var out []probe.TakeoverRecord
	for _, z := range snap.Zones {
		if len(want) > 0 && !want[strings.ToLower(z.Name)] && !want[z.ID] {
			continue
		}
		for _, r := range z.Records {
			if strings.EqualFold(r.Type, "CNAME") && r.Content != "" {
				out = append(out, probe.TakeoverRecord{Zone: z.Name, Name: r.Name, Target: r.Content, Proxied: r.Proxied})
			}
		}
	}
	return out
}

func takeoverStatus(r *probe.TakeoverResult) string {
	switch {
	case r.Error != "" || r.Counts.Candidates > 0:
		return "bad"
	case r.Counts.Possible > 0 || r.Counts.Dangling > 0:
		return "warn"
	}
	return "ok"
}

func takeoverSummary(r *probe.TakeoverResult) string {
	if r.Error != "" {
		return r.Error
	}
	c := r.Counts
	parts := []string{fmt.Sprintf("%d CNAME(s) checked", c.Checked)}
	add := func(n int, s string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	add(c.Candidates, "takeover candidate(s)")
	add(c.Possible, "possible")
	add(c.Dangling, "dangling")
	if c.Candidates+c.Possible+c.Dangling == 0 {
		parts = append(parts, "none dangling")
	}
	add(c.Skipped, "skipped (other targets)")
	add(c.HTTPGets, "HTTP GET(s)")
	return strings.Join(parts, " · ")
}
