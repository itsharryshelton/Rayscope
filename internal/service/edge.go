package service

import (
	"context"
	"net/netip"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/cfips"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// EdgePrefixes returns a customer's own Cloudflare-served prefixes (BYOIP /
// Magic Transit / Spectrum), which customer-aware checks treat as
// Cloudflare's edge rather than an origin. Unknown customers have none.
func (s *Service) EdgePrefixes(customerID string) []netip.Prefix {
	if customerID == "" {
		return nil
	}
	c, err := s.Store.GetCustomer(customerID)
	if err != nil {
		return nil
	}
	return edgeOf(c)
}

func edgeOf(c *store.Customer) []netip.Prefix {
	ps, _ := probe.ParsePrefixes(c.EdgePrefixes)
	return ps
}

// defaultEdge returns spec's own edge prefixes, or the active customer's
// when the spec names none.
func (s *Service) defaultEdge(own []string) []string {
	if own != nil {
		return own
	}
	if id := s.Store.ActiveCustomer(); id != "" {
		if c, err := s.Store.GetCustomer(id); err == nil && len(c.EdgePrefixes) > 0 {
			return c.EdgePrefixes
		}
	}
	return nil
}

// OriginCandidates lists the hostnames in a customer's pulled DNS whose
// A/AAAA content is neither Cloudflare's nor the customer's own edge
// prefixes. It returns nil when nothing has been pulled.
func (s *Service) OriginCandidates(customerID string) ([]cfcli.OriginCandidate, error) {
	snap, err := s.CFData(customerID)
	if err != nil || snap == nil {
		return nil, err
	}
	return snap.OriginCandidates(s.EdgePrefixes(customerID)...), nil
}

// CFIPs reports the Cloudflare IP ranges in use (live, cached or embedded).
// With refresh it fetches the public list first; on failure the current list
// is kept and the error is returned alongside its status.
func (s *Service) CFIPs(ctx context.Context, refresh bool) (cfips.Status, error) {
	if !refresh {
		return cfips.Current(), nil
	}
	return cfips.Refresh(ctx, s.Store.Dir)
}
