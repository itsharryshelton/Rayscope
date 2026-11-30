package service

import (
	"context"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/diagnose"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func TestDiagnoseInput(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, Source: "cli"}
	if _, err := st.SaveCustomer(store.Customer{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	snap := &cfcli.Snapshot{Zones: []cfcli.Zone{{Name: "example.com", Settings: map[string]string{"ssl": "full"}, Records: []cfcli.Record{
		{Type: "A", Name: "www.example.com", Content: "203.0.113.10", Proxied: true},
	}}}}
	if err := st.SaveCustomerData("acme", snap); err != nil {
		t.Fatal(err)
	}
	norm := func(sp diagnose.Spec) diagnose.Spec {
		n, err := diagnose.Normalize(sp)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	ips := func(in diagnose.Input) string {
		var out []string
		for _, tg := range in.Targets {
			out = append(out, tg.IP)
		}
		return strings.Join(out, ",")
	}

	// No customer active: only the given IPs, no zone.
	in := s.diagnoseInput(context.Background(), norm(diagnose.Spec{Host: "www.example.com", OriginIPs: []string{"198.51.100.1"}, FromCustomer: true}))
	if ips(in) != "198.51.100.1" || in.Zone != nil || len(in.Notes) == 0 {
		t.Errorf("no customer: ips %s zone %+v notes %v", ips(in), in.Zone, in.Notes)
	}

	if err := st.SetActiveCustomer("acme"); err != nil {
		t.Fatal(err)
	}
	// Active customer, no IPs: IPs and mode from the snapshot.
	in = s.diagnoseInput(context.Background(), norm(diagnose.Spec{Host: "www.example.com"}))
	if ips(in) != "203.0.113.10" || in.Zone == nil || in.Zone.SSL != "full" || in.Zone.Customer != "acme" {
		t.Errorf("active customer: ips %s zone %+v", ips(in), in.Zone)
	}
	// Given IPs win, but the zone context is still used.
	in = s.diagnoseInput(context.Background(), norm(diagnose.Spec{Host: "www.example.com", OriginIPs: []string{"198.51.100.1"}}))
	if ips(in) != "198.51.100.1" || in.Zone == nil {
		t.Errorf("given IPs: ips %s zone %+v", ips(in), in.Zone)
	}
	// FromCustomer adds the snapshot's IPs to the given ones.
	in = s.diagnoseInput(context.Background(), norm(diagnose.Spec{Host: "www.example.com", OriginIPs: []string{"198.51.100.1"}, FromCustomer: true}))
	if ips(in) != "198.51.100.1,203.0.113.10" {
		t.Errorf("from customer: ips %s", ips(in))
	}
}

func TestDiagnoseInvalidSpecIsRecorded(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Store: st, Source: "cli"}
	run := s.Diagnose(context.Background(), diagnose.Spec{Host: "www.example.com", SSLMode: "medium"})
	if run.Result.Error == "" || run.HistoryID == "" {
		t.Fatalf("want a recorded error, got %+v", run)
	}
	e, err := st.Get(run.HistoryID)
	if err != nil || e.Kind != "diagnose" || e.Status != "bad" {
		t.Errorf("history entry %+v, %v", e, err)
	}
}
