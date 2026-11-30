package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func TestBuildReport(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Store: st, Source: "cli"}
	if _, err := st.SaveCustomer(store.Customer{ID: "acme", Name: "Acme Ltd"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	mk := func(id, cust string, at time.Time, kind string) {
		hop := probe.Hop{URL: "https://www.example.com/", Status: 200, RemoteIP: "203.0.113.9"}
		_, err := st.Save(store.Entry{ID: id, Kind: kind, Title: "GET https://www.example.com/?key=hunter2", Status: "ok", Customer: cust, CreatedAt: at},
			probe.RequestResult{Spec: probe.RequestSpec{URL: "https://www.example.com/?key=hunter2"}, Hops: []probe.Hop{hop}})
		if err != nil {
			t.Fatal(err)
		}
	}
	mk("a-recent", "acme", now.Add(-time.Hour), "request")
	mk("b-old", "acme", now.AddDate(0, 0, -10), "request")
	mk("c-other", "globex", now.Add(-2*time.Hour), "request")
	mk("d-report", "acme", now.Add(-30*time.Minute), "report")

	run, err := svc.BuildReport(ReportSpec{Customer: "acme", Since: "7d"})
	if err != nil {
		t.Fatal(err)
	}
	r := run.Result
	if r.Entries != 1 || r.EntryIDs[0] != "a-recent" || r.Customer != "Acme Ltd" || r.Format != "md" || run.HistoryID != "" || r.Path != "" {
		t.Fatalf("filter result %+v", r)
	}
	if strings.Contains(r.Content, "203.0.113.9") || strings.Contains(r.Content, "hunter2") || !strings.Contains(r.Content, "origin-1") || !r.Redacted {
		t.Errorf("content not redacted:\n%s", r.Content)
	}

	saved, err := svc.BuildReport(ReportSpec{IDs: []string{"c-other", "a-recent", "a-recent"}, Format: "html", Save: true, RedactOriginIPs: new(false)})
	if err != nil {
		t.Fatal(err)
	}
	sr := saved.Result
	if sr.Entries != 2 || sr.Customer != "" || sr.Format != "html" || saved.HistoryID == "" || len(sr.Warnings) == 0 {
		t.Fatalf("ids result %+v", sr)
	}
	if filepath.Dir(sr.Path) != svc.ReportsDir() || !strings.HasPrefix(filepath.Base(sr.Path), "report-all-") || filepath.Ext(sr.Path) != ".html" {
		t.Errorf("saved path %q", sr.Path)
	}
	b, err := os.ReadFile(sr.Path)
	if err != nil || !strings.Contains(string(b), "203.0.113.9") || !strings.HasPrefix(string(b), "<!doctype html>") {
		t.Errorf("saved file: %v", err)
	}
	e, err := st.Get(saved.HistoryID)
	if err != nil || e.Kind != "report" || e.Status != "warn" {
		t.Errorf("history entry %+v %v", e, err)
	}

	for _, bad := range []ReportSpec{{IDs: []string{"nope"}}, {Since: "garbage"}, {Since: "1d", Until: "2d"}} {
		if _, err := svc.BuildReport(bad); err == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
}
