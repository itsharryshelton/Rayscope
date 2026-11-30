package diagnose

import (
	"context"
	"net/netip"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
)

// A customer's own edge ranges (BYOIP, Magic Transit, Spectrum) are
// Cloudflare, not origin: they are neither offered as origin targets from the
// snapshot nor probed directly when given.
func TestCustomerEdgePrefixesAreNotOrigins(t *testing.T) {
	byoip := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	snap := &cfcli.Snapshot{Zones: []cfcli.Zone{{Name: "example.com", Records: []cfcli.Record{
		{Type: "A", Name: "www.example.com", Content: "203.0.113.10", Proxied: true},
		{Type: "A", Name: "www.example.com", Content: "198.51.100.20", Proxied: true},
	}}}}

	_, without, _, _ := FromSnapshot(snap, "www.example.com")
	_, with, _, _ := FromSnapshot(snap, "www.example.com", byoip...)
	if len(without) != 2 {
		t.Fatalf("without edge prefixes: %d targets, want 2", len(without))
	}
	if len(with) != 1 || with[0].IP != "198.51.100.20" {
		t.Fatalf("with edge prefixes: targets = %+v, want only 198.51.100.20", with)
	}

	o := probeOrigin(context.Background(), Env{}, Spec{Host: "www.example.com"}, Target{IP: "203.0.113.10", Source: "given"}, byoip)
	if !o.Cloudflare {
		t.Errorf("an address in the customer's edge prefixes should be marked Cloudflare, got %+v", o)
	}
}
