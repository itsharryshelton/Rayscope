package service

import (
	"context"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func testSnapshot() *cfcli.Snapshot {
	return &cfcli.Snapshot{Zones: []cfcli.Zone{
		{ID: "z1", Name: "example.com", NameServers: []string{"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"}, Records: []cfcli.Record{
			{Type: "CNAME", Name: "www.example.com", Content: "example.netlify.app", Proxied: true},
			{Type: "A", Name: "example.com", Content: "192.0.2.1"},
			{Type: "CNAME", Name: "assets.example.com", Content: "assets.s3.amazonaws.com"},
		}},
		{ID: "z2", Name: "eu.example.com", NameServers: []string{"cat.ns.cloudflare.com", "dan.ns.cloudflare.com"}, Records: []cfcli.Record{
			{Type: "cname", Name: "shop.eu.example.com", Content: "shop.myshopify.com"},
		}},
		{ID: "z3", Name: "other.org", Records: []cfcli.Record{{Type: "CNAME", Name: "x.other.org", Content: "y.github.io"}}},
	}}
}

func TestZoneNameServers(t *testing.T) {
	snap := testSnapshot()
	cases := map[string]string{
		"example.com":          "ada.ns.cloudflare.com",
		"www.example.com":      "ada.ns.cloudflare.com",
		"eu.example.com":       "cat.ns.cloudflare.com", // longest match wins
		"shop.eu.example.com":  "cat.ns.cloudflare.com",
		"notexample.com":       "",
		"other.org":            "", // zone without nameservers in the pull
		"www.other.org":        "",
		"example.com.evil.net": "",
	}
	for name, want := range cases {
		got := ""
		if ns := zoneNameServers(snap, name); len(ns) > 0 {
			got = ns[0]
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestTakeoverRecords(t *testing.T) {
	snap := testSnapshot()
	if got := takeoverRecords(snap, nil); len(got) != 4 {
		t.Fatalf("all zones: %+v", got)
	}
	got := takeoverRecords(snap, []string{"EU.example.com."})
	if len(got) != 1 || got[0].Name != "shop.eu.example.com" || got[0].Target != "shop.myshopify.com" || got[0].Zone != "eu.example.com" {
		t.Fatalf("zone filter: %+v", got)
	}
	if got := takeoverRecords(snap, []string{"z1"}); len(got) != 2 || !got[0].Proxied {
		t.Fatalf("zone id filter / proxied flag: %+v", got)
	}
}

func TestChecksStatusAndSummary(t *testing.T) {
	cs := []probe.DNSCheck{
		{ID: "delegation", Level: "ok", Title: "fine"},
		{ID: "caa", Level: "warn", Title: "CAA permits only some"},
		{ID: "dnssec", Level: "bad", Title: "Stale DS"},
		{ID: "lame", Level: "bad", Title: "Lame"},
	}
	if got := checksStatus("ok", cs); got != "bad" {
		t.Errorf("status %s", got)
	}
	if got := checksStatus("ok", cs[:2]); got != "warn" {
		t.Errorf("status %s", got)
	}
	if got := checksStatus("bad", cs[:1]); got != "bad" {
		t.Errorf("flag status lost: %s", got)
	}
	if got := checksSummary(cs); got != "checks: 2 bad, 1 warn — Stale DS" {
		t.Errorf("summary %q", got)
	}
	if got := checksSummary(cs[:1]); got != "1 checks OK" {
		t.Errorf("summary %q", got)
	}
	if checksSummary(nil) != "" {
		t.Error("no checks, no summary")
	}
}

func TestDNSTakeoverErrors(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, Source: "cli"}
	ctx := context.Background()
	if _, err := s.DNSTakeover(ctx, TakeoverRequest{}); err == nil || !strings.Contains(err.Error(), "no active customer") {
		t.Fatalf("no names, no customer: %v", err)
	}
	c, err := st.SaveCustomer(store.Customer{Name: "Acme", CFProfile: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveCustomer(c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DNSTakeover(ctx, TakeoverRequest{FromCustomer: true}); err == nil || !strings.Contains(err.Error(), "no Cloudflare pull") {
		t.Fatalf("no pull: %v", err)
	}
	if err := st.SaveCustomerData(c.ID, &cfcli.Snapshot{Zones: []cfcli.Zone{{Name: "acme.com"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DNSTakeover(ctx, TakeoverRequest{}); err == nil || !strings.Contains(err.Error(), "no CNAME records") {
		t.Fatalf("no CNAMEs: %v", err)
	}
	if _, err := s.DNSTakeover(ctx, TakeoverRequest{Customer: "ghost"}); err == nil {
		t.Fatal("unknown customer accepted")
	}
}
