package service

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/diagnose"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// DiagnoseRun is an origin diagnosis plus its history id.
type DiagnoseRun struct {
	HistoryID string           `json:"historyId,omitempty"`
	Result    *diagnose.Result `json:"result"`
}

// Diagnose explains (or predicts) Cloudflare 52x errors for a host: it checks
// the edge, then probes each origin IP directly and predicts every SSL/TLS
// mode. Origin IPs come from spec.OriginIPs, else (or also, with
// FromCustomer) from the customer's pulled DNS; the zone's SSL/TLS mode and
// Authenticated Origin Pulls come from the customer's pulled settings unless
// spec.SSLMode is given. The edge request, TLS handshakes and origin requests
// are each recorded as their own history runs.
func (s *Service) Diagnose(ctx context.Context, spec diagnose.Spec) *DiagnoseRun {
	n, err := diagnose.Normalize(spec)
	if err != nil {
		res := &diagnose.Result{Spec: spec, StartedAt: time.Now(), Host: spec.Host, Error: err.Error(), Origins: []diagnose.Origin{}}
		e := store.Entry{Kind: "diagnose", Title: "Diagnose · " + spec.Host, Target: spec.Host, Status: "bad", Summary: res.Error}
		return &DiagnoseRun{HistoryID: s.save(e, res), Result: res}
	}
	in := s.diagnoseInput(ctx, n)
	env := diagnose.Env{
		Request: func(ctx context.Context, rs probe.RequestSpec) *probe.RequestResult { return s.Request(ctx, rs).Result },
		TLS:     func(ctx context.Context, ts probe.TLSSpec) *probe.TLSResult { return s.TLS(ctx, ts).Result },
	}
	res := diagnose.Run(ctx, env, in)
	e := store.Entry{Kind: "diagnose", Title: "Diagnose · " + res.Host + res.Path, Target: res.Host, Status: res.Status(), Summary: res.Summary()}
	if n.Customer != "" {
		e.Customer = n.Customer
	}
	if res.SSLMode != "" {
		e.Tags = append(e.Tags, "ssl:"+res.SSLMode)
	}
	return &DiagnoseRun{HistoryID: s.save(e, res), Result: res}
}

// diagnoseInput resolves the origin IPs and zone context for a normalised spec.
func (s *Service) diagnoseInput(ctx context.Context, spec diagnose.Spec) diagnose.Input {
	in := diagnose.Input{Spec: spec}
	for _, ip := range spec.OriginIPs {
		in.Targets = append(in.Targets, diagnose.Target{IP: ip, Source: "given"})
	}
	custID := strings.TrimSpace(spec.Customer)
	if custID == "" && s.Store != nil {
		custID = s.Store.ActiveCustomer()
	}
	if custID == "" {
		if spec.FromCustomer {
			in.Notes = append(in.Notes, "No customer is active, so no pulled DNS or zone settings were used.")
		}
		return in
	}
	in.EdgePrefixes = s.EdgePrefixes(custID)
	snap, err := s.CFData(custID)
	if err != nil || snap == nil {
		if spec.FromCustomer || len(spec.OriginIPs) == 0 {
			in.Notes = append(in.Notes, "Customer "+custID+" has no pulled Cloudflare data — pull it (with settings) to use its DNS and SSL/TLS mode.")
		}
		return in
	}
	zone, targets, external, notes := diagnose.FromSnapshot(snap, spec.Host, in.EdgePrefixes...)
	if zone != nil {
		zone.Customer = custID
	}
	in.Zone = zone
	in.Notes = append(in.Notes, notes...)
	if len(spec.OriginIPs) > 0 && !spec.FromCustomer {
		return in // the given IPs win; the snapshot only supplies the zone context
	}
	in.Targets = append(in.Targets, targets...)
	for _, name := range external {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(rctx, name)
		cancel()
		if err != nil {
			in.Notes = append(in.Notes, "Couldn't resolve "+name+": "+err.Error())
			continue
		}
		for _, a := range addrs {
			in.Targets = append(in.Targets, diagnose.Target{IP: a.IP.String(), Source: "CNAME target " + name + " (resolved here)"})
		}
	}
	return in
}
