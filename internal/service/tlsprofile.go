package service

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

// Browser TLS profiles (uTLS ClientHello impersonation) can make a request
// look like a real browser to bot detection. They are for testing a
// customer's own Bot Management configuration, so every front end goes
// through this gate: a browser profile is allowed only while an active
// customer is set and only for hosts inside that customer's zones (the
// customer's zone list, or the zones in its pulled Cloudflare snapshot).
// probe refuses browser profiles when no authoriser is installed, so a path
// that skips the service layer fails closed.

// tlsScopeError explains why a host is outside the active customer's scope.
type tlsScopeError struct{ detail string }

func (e *tlsScopeError) Error() string {
	return "browser TLS profiles are limited to the active customer's zones: " + e.detail + " — set an active customer that owns this host"
}

func (e *tlsScopeError) Unwrap() error { return probe.ErrBrowserTLSScope }

type tlsScope struct {
	name  string
	zones []string
}

// tlsGate installs the browser-TLS-profile authoriser for the active
// customer into ctx. The customer and zones are read once, on first use.
func (s *Service) tlsGate(ctx context.Context) context.Context {
	var (
		once  sync.Once
		scope *tlsScope
		err   error
	)
	return probe.WithTLSProfileAuthoriser(ctx, func(host string) error {
		once.Do(func() { scope, err = s.loadTLSScope() })
		if err != nil {
			return err
		}
		return scope.allow(host)
	})
}

func (s *Service) loadTLSScope() (*tlsScope, error) {
	if s.Store == nil {
		return nil, probe.ErrBrowserTLSScope
	}
	id := s.Store.ActiveCustomer()
	if id == "" {
		return nil, probe.ErrBrowserTLSScope
	}
	c, err := s.Store.GetCustomer(id)
	if err != nil {
		return nil, &tlsScopeError{detail: "active customer " + id + " can't be loaded (" + err.Error() + ")"}
	}
	zones := append([]string(nil), c.Zones...)
	if snap, _ := s.CFData(c.ID); snap != nil {
		for _, z := range snap.Zones {
			zones = append(zones, z.Name)
		}
	}
	return &tlsScope{name: c.Name, zones: cleanZones(zones)}, nil
}

func (sc *tlsScope) allow(host string) error {
	if HostInZones(host, sc.zones) {
		return nil
	}
	if len(sc.zones) == 0 {
		return &tlsScopeError{detail: sc.name + " has no zones (add its zones or pull its Cloudflare account)"}
	}
	return &tlsScopeError{detail: fmt.Sprintf("%s isn't in %s's zones (%s)", host, sc.name, strings.Join(sc.zones, ", "))}
}

// cleanZones normalises zone names and drops anything that can't be a zone
// (IPs, single labels such as a bare TLD).
func cleanZones(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, z := range in {
		z = strings.TrimPrefix(probe.CanonicalHost(z), "*.")
		if z == "" || !strings.Contains(z, ".") || net.ParseIP(z) != nil || seen[z] {
			continue
		}
		seen[z] = true
		out = append(out, z)
	}
	sort.Strings(out)
	return out
}

// HostInZones reports whether host is one of zones or a subdomain of one.
// IP literals are never in scope.
func HostInZones(host string, zones []string) bool {
	host = probe.CanonicalHost(host)
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	for _, z := range cleanZones(zones) {
		if host == z || strings.HasSuffix(host, "."+z) {
			return true
		}
	}
	return false
}

// RunTest runs one suite test without saving it, through the TLS gate.
func (s *Service) RunTest(ctx context.Context, d suite.Defaults, t suite.Test) suite.TestResult {
	return suite.RunTest(s.tlsGate(ctx), d, t)
}
