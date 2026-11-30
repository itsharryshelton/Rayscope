package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func testService(t *testing.T) *Service {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Source: "cli"}
}

func secretServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "respsecret", Path: "/", HttpOnly: true})
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("hello " + r.URL.Path))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRequestHistoryIsRedacted(t *testing.T) {
	srv := secretServer(t)
	for _, keep := range []bool{false, true} {
		s := testService(t)
		if err := s.SetKeepSecrets(keep); err != nil {
			t.Fatal(err)
		}
		run := s.Request(context.Background(), probe.RequestSpec{URL: srv.URL + "/p?token=urlsecret&page=1",
			Headers: []probe.Header{{Name: "Authorization", Value: "Bearer reqsecret"}, {Name: "Accept", Value: "text/plain"}}})
		if run.HistoryID == "" {
			t.Fatal("not saved")
		}
		// The live result keeps everything.
		live := run.Result.Final()
		if live == nil || !strings.Contains(run.Result.Curl, "reqsecret") || !strings.Contains(live.URL, "urlsecret") || live.Headers[len(live.Headers)-1].Value != "session=respsecret; Path=/; HttpOnly" {
			t.Fatalf("live result was redacted: %+v", run.Result)
		}
		e, err := s.Store.Get(run.HistoryID)
		if err != nil {
			t.Fatal(err)
		}
		stored := string(e.Data) + e.Title + e.Target
		for _, sec := range []string{"urlsecret", "reqsecret", "respsecret"} {
			if got := strings.Contains(stored, sec); got != keep {
				t.Errorf("keep=%v: %q in history = %v", keep, sec, got)
			}
		}
		if !keep {
			for _, want := range []string{"Bearer [redacted]", "session=[redacted]", "text/plain", "no-store", "page=1", "hello /p"} {
				if !strings.Contains(stored, want) {
					t.Errorf("history missing %q", want)
				}
			}
			if strings.Contains(e.Title, "urlsecret") || !strings.Contains(e.Title, "token=[redacted]") {
				t.Errorf("title = %q", e.Title)
			}
		}
	}
}

func TestRedactHistoryRewritesOldEntries(t *testing.T) {
	s := testService(t)
	old := &probe.RequestResult{Spec: probe.RequestSpec{URL: "https://example.com/?key=oldsecret"},
		Hops: []probe.Hop{{Status: 200, Headers: []probe.Header{{Name: "Set-Cookie", Value: "a=oldcookie"}}}}}
	if _, err := s.Store.Save(store.Entry{Kind: "request", Title: "GET https://example.com/?key=oldsecret"}, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Save(store.Entry{Kind: "dns", Title: "DNS example.com"}, map[string]any{"name": "example.com"}); err != nil {
		t.Fatal(err)
	}
	n, err := s.RedactHistory()
	if err != nil || n != 1 {
		t.Fatalf("RedactHistory = %d, %v; want 1", n, err)
	}
	es, _ := s.Store.List(store.ListOptions{Kind: "request"})
	e, _ := s.Store.Get(es[0].ID)
	if strings.Contains(string(e.Data)+e.Title, "oldsecret") || strings.Contains(string(e.Data), "oldcookie") {
		t.Errorf("old entry still has secrets: %s %s", e.Title, e.Data)
	}
	if n, _ := s.RedactHistory(); n != 0 {
		t.Errorf("second pass rewrote %d entries", n)
	}
}

func TestCustomerEdgePrefixes(t *testing.T) {
	s := testService(t)
	if _, err := s.Store.SaveCustomer(store.Customer{Name: "Acme", EdgePrefixes: []string{"203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	snap := &cfcli.Snapshot{Zones: []cfcli.Zone{{Name: "acme.com", Records: []cfcli.Record{
		{Type: "A", Name: "www.acme.com", Content: "203.0.113.5", Proxied: true},
		{Type: "A", Name: "origin.acme.com", Content: "198.51.100.5"},
	}}}}
	if err := s.Store.SaveCustomerData("acme", snap); err != nil {
		t.Fatal(err)
	}
	cands, err := s.OriginCandidates("acme")
	if err != nil || len(cands) != 1 || cands[0].Host != "origin.acme.com" {
		t.Errorf("candidates = %+v %v", cands, err)
	}
	if got := s.defaultEdge(nil); got != nil {
		t.Errorf("no active customer: %v", got)
	}
	_ = s.Store.SetActiveCustomer("acme")
	if got := s.defaultEdge(nil); len(got) != 1 || got[0] != "203.0.113.0/24" {
		t.Errorf("active customer's prefixes = %v", got)
	}
	if got := s.defaultEdge([]string{}); got == nil || len(got) != 0 {
		t.Errorf("an explicit empty list must win: %v", got)
	}
	if len(s.EdgePrefixes("ghost")) != 0 {
		t.Error("unknown customer has no prefixes")
	}
}
