package service

import (
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func testServiceAcme(t *testing.T) *Service {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveCustomer(store.Customer{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Source: "cli"}
}

// pull stores a snapshot the way CFPullWith does (archive, then save).
func pull(t *testing.T, s *Service, snap *cfcli.Snapshot) {
	t.Helper()
	if err := s.Store.ArchiveCustomerData("acme"); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SaveCustomerData("acme", snap); err != nil {
		t.Fatal(err)
	}
}

func snapWith(at time.Time, ssl string, records ...cfcli.Record) *cfcli.Snapshot {
	return &cfcli.Snapshot{PulledAt: at, Zones: []cfcli.Zone{{ID: "z1", Name: "example.com", Settings: map[string]string{"ssl": ssl}, Records: records}}}
}

func TestCFAuditRecordsAndReplaces(t *testing.T) {
	s := testServiceAcme(t)
	if _, err := s.CFAudit("acme"); err == nil || !strings.Contains(err.Error(), "pull the account first") {
		t.Fatalf("audit without data: %v", err)
	}
	if err := s.Store.SaveCustomerData("acme", snapWith(time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC), "flexible")); err != nil {
		t.Fatal(err)
	}
	run, err := s.CFAudit("acme")
	if err != nil {
		t.Fatal(err)
	}
	if run.HistoryID == "" || run.Result.Counts["bad"] != 1 || run.Result.Full {
		t.Errorf("audit = %+v", run.Result)
	}
	e, err := s.Store.Get(run.HistoryID)
	if err != nil || e.Kind != "audit" || e.Status != "bad" || e.Customer != "acme" || !strings.Contains(e.Summary, "1 bad") || !strings.Contains(e.Summary, "quick pull") {
		t.Fatalf("history entry = %+v, %v", e, err)
	}
	// Auditing the same snapshot again replaces the entry…
	run2, _ := s.CFAudit("acme")
	if es, _ := s.Store.List(store.ListOptions{Kind: "audit"}); len(es) != 1 || es[0].ID != run2.HistoryID {
		t.Errorf("re-audit should replace the entry: %v", es)
	}
	// …unless someone annotated it.
	if _, err := s.Store.Annotate(run2.HistoryID, "claude", "looked at this"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CFAudit("acme"); err != nil {
		t.Fatal(err)
	}
	if es, _ := s.Store.List(store.ListOptions{Kind: "audit"}); len(es) != 2 {
		t.Errorf("annotated audit must be kept: %d entries", len(es))
	}
}

func TestCFDiffAgainstPreviousPull(t *testing.T) {
	s := testServiceAcme(t)
	t0 := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	pull(t, s, snapWith(t0, "strict", cfcli.Record{ID: "r1", Type: "A", Name: "www.example.com", Content: "203.0.113.10", Proxied: true}))

	run, err := s.CFDiff("acme", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if run.Result.Diff != nil || run.HistoryID != "" || !strings.Contains(run.Result.Note, "Only one pull") {
		t.Errorf("first pull diff = %+v", run)
	}

	pull(t, s, snapWith(t0.Add(24*time.Hour), "flexible", cfcli.Record{ID: "r1", Type: "A", Name: "www.example.com", Content: "203.0.113.10"}))
	run, err = s.CFDiff("acme", "", false)
	if err != nil {
		t.Fatal(err)
	}
	d := run.Result.Diff
	if d == nil || d.Counts["changed"] != 2 || d.Counts["notable"] != 2 || run.HistoryID != "" {
		t.Fatalf("diff = %+v (history %q)", d, run.HistoryID)
	}
	if len(run.Result.Versions) != 1 || run.Result.Against != run.Result.Versions[0].Name || run.Result.Previous == nil || !run.Result.Previous.PulledAt.Equal(t0) {
		t.Errorf("against = %q versions = %v previous = %+v", run.Result.Against, run.Result.Versions, run.Result.Previous)
	}
	rec, err := s.CFDiff("acme", "", true)
	if err != nil || rec.HistoryID == "" {
		t.Fatalf("recorded diff: %v", err)
	}
	if e, _ := s.Store.Get(rec.HistoryID); e == nil || e.Kind != "cfdiff" || e.Status != "warn" || e.Summary != "2 changed · 2 notable" {
		t.Errorf("diff entry = %+v", e)
	}
	if _, err := s.CFDiff("acme", "../../state.json", false); err == nil {
		t.Error("a path as version must be rejected")
	}
}

func TestPullDiffSkipsFailedPull(t *testing.T) {
	prev := snapWith(time.Now(), "strict")
	failed := &cfcli.Snapshot{Errors: []string{"cf zones list: not logged in"}}
	if d := pullDiff(prev, failed); d != nil {
		t.Errorf("a pull that read nothing must not diff as 'everything removed': %+v", d)
	}
	if d := pullDiff(failed, prev); d != nil {
		t.Error("diffing against a failed pull would show every zone as added")
	}
	if d := pullDiff(nil, prev); d != nil {
		t.Error("first pull has no diff")
	}
	if d := pullDiff(prev, snapWith(time.Now(), "full")); d == nil || d.Counts["changed"] != 1 {
		t.Errorf("diff = %+v", d)
	}
}
