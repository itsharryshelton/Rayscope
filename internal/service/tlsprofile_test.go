package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

func TestHostInZones(t *testing.T) {
	zones := []string{"acme.test", "Shop.Example.", "*.wild.test", "com", "203.0.113.5"}
	cases := []struct {
		host string
		want bool
	}{
		{"acme.test", true},
		{"www.acme.test", true},
		{"a.b.acme.test", true},
		{"WWW.ACME.TEST.", true},
		{"www.acme.test:8443", true},
		{"shop.example", true},
		{"api.wild.test", true},
		{"notacme.test", false},
		{"acme.test.evil.net", false},
		{"example", false},
		{"anything.com", false}, // a bare TLD is never a zone
		{"203.0.113.5", false},  // IPs are never in scope
		{"", false},
	}
	for _, c := range cases {
		if got := HostInZones(c.host, zones); got != c.want {
			t.Errorf("HostInZones(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func gateService(t *testing.T) *Service {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Source: "test"}
}

func TestTLSGateScope(t *testing.T) {
	s := gateService(t)
	check := func(host string) error { return probe.AuthoriseTLSProfile(s.tlsGate(context.Background()), host) }

	// No active customer: refused with the exact message.
	if err := check("www.acme.test"); err == nil || err.Error() != probe.ErrBrowserTLSScope.Error() {
		t.Fatalf("no customer: %v", err)
	}

	// Customer with no zones and nothing pulled.
	if _, err := s.Store.SaveCustomer(store.Customer{Name: "Empty"}); err != nil {
		t.Fatal(err)
	}
	_ = s.Store.SetActiveCustomer("empty")
	if err := check("www.acme.test"); err == nil || !strings.Contains(err.Error(), "has no zones") || !errors.Is(err, probe.ErrBrowserTLSScope) {
		t.Errorf("no zones: %v", err)
	}

	// Zones from the customer record and from its pulled snapshot.
	if _, err := s.Store.SaveCustomer(store.Customer{Name: "Acme", Zones: []string{"acme.test"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SaveCustomerData("acme", cfcli.Snapshot{Zones: []cfcli.Zone{{ID: "z1", Name: "pulled.test"}}}); err != nil {
		t.Fatal(err)
	}
	_ = s.Store.SetActiveCustomer("acme")
	for _, h := range []string{"acme.test", "www.acme.test", "api.pulled.test"} {
		if err := check(h); err != nil {
			t.Errorf("%s should be allowed: %v", h, err)
		}
	}
	for _, h := range []string{"www.other.test", "acme.test.evil.net", "127.0.0.1"} {
		err := check(h)
		if err == nil || !errors.Is(err, probe.ErrBrowserTLSScope) || !strings.Contains(err.Error(), "isn't in Acme's zones (acme.test, pulled.test)") ||
			!strings.HasPrefix(err.Error(), "browser TLS profiles are limited to the active customer's zones") {
			t.Errorf("%s: %v", h, err)
		}
	}
}

// tlsServer is a local HTTPS server reached as https://<host>:<port> pinned
// to 127.0.0.1.
func tlsServer(t *testing.T) (port string, conns *atomic.Int32) {
	n := new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			n.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return port, n
}

// Every front end goes through the service: request, matrix, suites and
// single test runs all refuse a browser profile outside the customer's zones.
func TestTLSGateFrontEnds(t *testing.T) {
	s := gateService(t)
	s.NoSave = true
	port, conns := tlsServer(t)
	url := "https://www.acme.test:" + port + "/"
	spec := probe.RequestSpec{URL: url, ResolveIP: "127.0.0.1", Insecure: true, TLSProfile: "chrome", TimeoutMs: 5000}
	ctx := context.Background()

	refused := func(what, errText string) {
		t.Helper()
		if !strings.Contains(errText, probe.ErrBrowserTLSScope.Error()) {
			t.Errorf("%s without a customer: error %q", what, errText)
		}
	}
	refused("request", s.Request(ctx, spec).Result.Error)
	m := s.Matrix(ctx, probe.MatrixSpec{Base: spec, UserAgents: []string{"chrome"}, TLSProfiles: []string{"go", "chrome"}})
	if len(m.Result.Rows) != 2 || m.Result.Rows[0].Status != 200 {
		t.Fatalf("matrix rows %+v", m.Result.Rows)
	}
	refused("matrix chrome row", m.Result.Rows[1].Error)
	su := suite.Suite{Name: "gate", Tests: []suite.Test{{Name: "chrome", Request: spec}}}
	refused("suite", s.RunSuiteValue(ctx, su).Result.Results[0].Error)
	refused("single test", s.RunTest(ctx, suite.Defaults{}, suite.Test{Name: "t", Request: spec}).Error)
	cmp := s.Compare(ctx, probe.CompareSpec{A: spec, B: spec})
	refused("compare", cmp.Result.A.Error)
	before := conns.Load()

	// The go row of the matrix connected; none of the refused ones did.
	if before != 1 {
		t.Errorf("%d connections reached the server, want 1 (the go matrix row)", before)
	}

	// With the customer active, the same request is allowed and fingerprinted.
	if _, err := s.Store.SaveCustomer(store.Customer{Name: "Acme", Zones: []string{"acme.test"}}); err != nil {
		t.Fatal(err)
	}
	_ = s.Store.SetActiveCustomer("acme")
	r := s.Request(ctx, spec).Result
	hop := r.Final()
	if r.Error != "" || hop == nil || hop.Status != 200 || hop.TLS == nil || hop.TLS.Client == nil || hop.TLS.Client.Profile != "chrome" {
		t.Fatalf("allowed request: %q %+v", r.Error, hop)
	}
	if !strings.HasPrefix(hop.TLS.Client.JA4, "t13d1516h") {
		t.Errorf("chrome JA4 = %s", hop.TLS.Client.JA4)
	}
	m = s.Matrix(ctx, probe.MatrixSpec{Base: spec, UserAgents: []string{"chrome"}, TLSProfiles: []string{"go", "chrome"}})
	for _, row := range m.Result.Rows {
		if row.Status != 200 || row.JA4 == "" || !strings.Contains(row.Label, "TLS "+row.TLSProfile) {
			t.Errorf("matrix row %+v", row)
		}
	}
	if m.Result.Rows[0].JA4 == m.Result.Rows[1].JA4 {
		t.Error("go and chrome rows should have different JA4s")
	}
	if s.RunSuiteValue(ctx, su).Result.Failed != 0 {
		t.Error("suite test should pass with the customer active")
	}
	// Out-of-scope host while a customer is active.
	other := spec
	other.URL = "https://www.other.test:" + port + "/"
	if e := s.Request(ctx, other).Result.Error; !strings.Contains(e, "www.other.test isn't in Acme's zones") {
		t.Errorf("out of scope: %q", e)
	}
}
