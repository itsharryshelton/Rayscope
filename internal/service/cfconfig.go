package service

import (
	"fmt"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// PullOptions selects what a Cloudflare pull reads.
type PullOptions struct {
	Settings bool `json:"settings"` // zone settings + Authenticated Origin Pulls
	Full     bool `json:"full"`     // also rules, page rules, Workers routes, LB, certificates, custom hostnames, DNSSEC, bot management, Tunnels (implies settings)
}

// pullDiff compares the replaced snapshot with the new one. There is no diff
// on the first pull, or when either pull read nothing (e.g. the cf profile's
// login had expired), which would otherwise look like every zone was deleted
// or added.
func pullDiff(prev, cur *cfcli.Snapshot) *cfcli.SnapshotDiff {
	failed := func(s *cfcli.Snapshot) bool { return len(s.Zones) == 0 && len(s.Errors) > 0 }
	if prev == nil || cur == nil || failed(prev) || failed(cur) {
		return nil
	}
	d := cfcli.Diff(prev, cur)
	return &d
}

// AuditResult is a configuration audit of a customer's stored snapshot.
type AuditResult struct {
	Customer     string          `json:"customer"`
	CustomerName string          `json:"customerName"`
	PulledAt     time.Time       `json:"pulledAt"`
	Full         bool            `json:"full"`
	Zones        int             `json:"zones"`
	Findings     []cfcli.Finding `json:"findings"`
	Counts       map[string]int  `json:"counts"` // bad / warn / info
}

// AuditRun is an audit plus its history id.
type AuditRun struct {
	HistoryID string       `json:"historyId,omitempty"`
	Result    *AuditResult `json:"result"`
}

// CFAudit audits the customer's last pulled snapshot (no network) and records
// it in history (kind "audit"). Re-auditing the same snapshot replaces the
// earlier un-annotated audit entry instead of adding another.
func (s *Service) CFAudit(customerID string) (*AuditRun, error) {
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	snap, err := s.CFData(c.ID)
	if err != nil {
		return nil, err
	}
	if snap == nil {
		return nil, fmt.Errorf("no Cloudflare data for %s yet: pull the account first (full config for the complete audit)", c.Name)
	}
	fs := cfcli.Audit(snap)
	res := &AuditResult{Customer: c.ID, CustomerName: c.Name, PulledAt: snap.PulledAt, Full: snap.Full, Zones: len(snap.Zones),
		Findings: fs, Counts: cfcli.AuditCounts(fs)}
	st := "ok"
	switch {
	case res.Counts["bad"] > 0:
		st = "bad"
	case res.Counts["warn"] > 0:
		st = "warn"
	}
	summary := fmt.Sprintf("%d bad · %d warn · %d info · %d zones", res.Counts["bad"], res.Counts["warn"], res.Counts["info"], res.Zones)
	if !snap.Full {
		summary += " · quick pull (full config not audited)"
	}
	tag := "snapshot:" + snap.PulledAt.UTC().Format(time.RFC3339)
	s.replaceUnannotated("audit", c.ID, tag)
	e := store.Entry{Kind: "audit", Title: "Config audit · " + c.Name, Target: c.Name, Customer: c.ID, Status: st, Summary: summary, Tags: []string{tag}}
	return &AuditRun{HistoryID: s.save(e, res), Result: res}, nil
}

// DiffResult is the change between two pulls of a customer.
type DiffResult struct {
	Customer     string               `json:"customer"`
	CustomerName string               `json:"customerName"`
	Against      string               `json:"against,omitempty"` // archived snapshot compared with
	Diff         *cfcli.SnapshotDiff  `json:"diff,omitempty"`
	Versions     []store.DataVersion  `json:"versions"` // archived snapshots, newest first
	Note         string               `json:"note,omitempty"`
	Previous     *cfcli.SnapshotStats `json:"previous,omitempty"`
	Current      *cfcli.SnapshotStats `json:"current,omitempty"`
}

// DiffRun is a diff plus its history id (empty when not recorded).
type DiffRun struct {
	HistoryID string      `json:"historyId,omitempty"`
	Result    *DiffResult `json:"result"`
}

// CFDiff compares the customer's current snapshot with an archived one:
// against is a version name from Versions, or "" for the previous pull. It
// reads stored data only. With record, the diff is saved in history (kind
// "cfdiff"); the app's panels pass false so viewing doesn't add entries.
func (s *Service) CFDiff(customerID, against string, record bool) (*DiffRun, error) {
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil, err
	}
	cur, err := s.CFData(c.ID)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, fmt.Errorf("no Cloudflare data for %s yet: pull the account first", c.Name)
	}
	vs, err := s.Store.CustomerDataVersions(c.ID)
	if err != nil {
		return nil, err
	}
	res := &DiffResult{Customer: c.ID, CustomerName: c.Name, Versions: vs, Current: cur.Stats()}
	var prev cfcli.Snapshot
	ok, err := s.Store.LoadCustomerDataVersion(c.ID, strings.TrimSpace(against), &prev)
	if err != nil {
		return nil, err
	}
	if !ok {
		res.Note = "Only one pull so far: changes show from the next pull on."
		return &DiffRun{Result: res}, nil
	}
	res.Against = strings.TrimSpace(against)
	if res.Against == "" && len(vs) > 0 {
		res.Against = vs[0].Name
	}
	res.Previous = prev.Stats()
	d := cfcli.Diff(&prev, cur)
	res.Diff = &d
	if !record {
		return &DiffRun{Result: res}, nil
	}
	st := "ok"
	if d.Counts["notable"] > 0 {
		st = "warn"
	}
	tag := "diff:" + prev.PulledAt.UTC().Format(time.RFC3339) + ">" + cur.PulledAt.UTC().Format(time.RFC3339)
	s.replaceUnannotated("cfdiff", c.ID, tag)
	e := store.Entry{Kind: "cfdiff", Title: "CF changes · " + c.Name, Target: c.Name, Customer: c.ID, Status: st, Summary: d.Summary(), Tags: []string{tag}}
	return &DiffRun{HistoryID: s.save(e, res), Result: res}, nil
}

// CFSnapshotVersions lists a customer's archived snapshots, newest first.
func (s *Service) CFSnapshotVersions(customerID string) ([]store.DataVersion, error) {
	return s.Store.CustomerDataVersions(customerID)
}

// replaceUnannotated deletes the customer's most recent entry of this kind
// when it carries the same tag (the same snapshot) and nobody annotated it.
func (s *Service) replaceUnannotated(kind, customerID, tag string) {
	if s.NoSave || s.Store == nil {
		return
	}
	es, err := s.Store.List(store.ListOptions{Kind: kind, Customer: customerID, Limit: 1})
	if err != nil || len(es) == 0 || len(es[0].Notes) > 0 {
		return
	}
	for _, t := range es[0].Tags {
		if t == tag {
			_ = s.Store.Delete(es[0].ID)
			return
		}
	}
}
