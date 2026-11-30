// Package service is the single entry point used by the desktop app, the CLI
// and the MCP server. Every run is recorded in the shared history store.
package service

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfips"
	"github.com/itsharryshelton/rayscope/internal/curlcmd"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

// Version of the tool.
const Version = "1.0.0"

// Service wires probes to storage.
type Service struct {
	Store  *store.Store
	Source string // app | cli | mcp
	NoSave bool
}

// New opens the default store.
func New(source string) (*Service, error) {
	st, err := store.Open("")
	if err != nil {
		return nil, err
	}
	cfips.Start(st.Dir) // cached Cloudflare ranges now; weekly refresh in the background
	return &Service{Store: st, Source: source}, nil
}

func (s *Service) save(e store.Entry, data any) string {
	if s.NoSave || s.Store == nil {
		return ""
	}
	e.Source = s.Source
	if e.Customer == "" {
		e.Customer = s.Store.ActiveCustomer()
	}
	e, data, ok := s.scrub(e, data) // redact credentials unless the user keeps them
	if !ok {
		return ""
	}
	saved, err := s.Store.Save(e, data)
	if err != nil {
		return ""
	}
	return saved.ID
}

// RequestRun is a request result plus its history id.
type RequestRun struct {
	HistoryID string               `json:"historyId,omitempty"`
	Result    *probe.RequestResult `json:"result"`
}

// Request performs an HTTP request.
func (s *Service) Request(ctx context.Context, spec probe.RequestSpec) *RequestRun {
	res := probe.Do(s.tlsGate(ctx), spec)
	res.Curl = curlcmd.Export(res.Spec, curlcmd.ExportOptions{})
	id := s.save(requestEntry(res), res)
	return &RequestRun{HistoryID: id, Result: res}
}

func requestEntry(res *probe.RequestResult) store.Entry {
	e := store.Entry{Kind: "request", Title: res.Spec.Method + " " + res.Spec.URL, Target: res.Spec.URL, CreatedAt: res.StartedAt, Status: "ok"}
	hop := res.Final()
	var parts []string
	if hop != nil && hop.Status > 0 {
		parts = append(parts, fmt.Sprint(hop.Status))
		if hop.Detect.CDN != "" {
			p := hop.Detect.CDN
			if hop.Detect.Colo != "" {
				p += " " + hop.Detect.Colo
			}
			parts = append(parts, p)
		}
		if b := hop.Detect.Block; b != nil && b.Blocked {
			parts = append(parts, b.Kind+codeSuffix(b.Code))
			e.Status = "bad"
		} else if hop.Status >= 400 {
			e.Status = "bad"
		} else if hop.Status >= 300 {
			e.Status = "warn"
		}
		if hop.Detect.CacheStatus != "" {
			parts = append(parts, "cache "+hop.Detect.CacheStatus)
		}
		parts = append(parts, fmt.Sprintf("%.0fms", hop.Timing.TotalMs))
		if len(res.Hops) > 1 {
			parts = append(parts, fmt.Sprintf("%d hops", len(res.Hops)))
		}
	}
	if res.Error != "" {
		parts = append(parts, res.Error)
		e.Status = "bad"
	}
	if res.Spec.ResolveIP != "" {
		e.Tags = append(e.Tags, "resolve:"+res.Spec.ResolveIP)
	}
	if res.Spec.TLSProfile != "" {
		e.Tags = append(e.Tags, "tls:"+res.Spec.TLSProfile)
	}
	e.Summary = strings.Join(parts, " · ")
	return e
}

func codeSuffix(c string) string {
	if c == "" {
		return ""
	}
	return " " + c
}

func flagStatus(fs []probe.Flag) string {
	st := "ok"
	for _, f := range fs {
		if f.Level == "bad" {
			return "bad"
		}
		if f.Level == "warn" {
			st = "warn"
		}
	}
	return st
}

// RunCurl parses a curl command and executes it.
func (s *Service) RunCurl(ctx context.Context, cmd string) (*RequestRun, []string, error) {
	p, err := curlcmd.Parse(cmd)
	if err != nil {
		return nil, nil, err
	}
	return s.Request(ctx, p.Spec), p.Warnings, nil
}

// TLSRun is a TLS inspection plus history id.
type TLSRun struct {
	HistoryID string           `json:"historyId,omitempty"`
	Result    *probe.TLSResult `json:"result"`
}

// TLS inspects a TLS endpoint.
func (s *Service) TLS(ctx context.Context, spec probe.TLSSpec) *TLSRun {
	res := probe.InspectTLS(ctx, spec)
	e := store.Entry{Kind: "tls", Title: fmt.Sprintf("TLS %s:%d", res.Host, res.Port), Target: res.Host, CreatedAt: res.StartedAt, Status: flagStatus(res.Flags)}
	var parts []string
	if n := res.Negotiated; n != nil {
		parts = append(parts, n.Version, n.Cipher)
		if n.KeyExchange != "" {
			parts = append(parts, n.KeyExchange)
		}
		if len(n.Chain) > 0 {
			parts = append(parts, firstNonEmpty(n.Chain[0].IssuerOrg, n.Chain[0].IssuerCN), fmt.Sprintf("%dd left", n.Chain[0].DaysLeft))
		}
	}
	if res.Error != "" {
		parts = append(parts, res.Error)
	}
	e.Summary = strings.Join(parts, " · ")
	return &TLSRun{HistoryID: s.save(e, res), Result: res}
}

// DNSRun is a DNS lookup plus history id.
type DNSRun struct {
	HistoryID string           `json:"historyId,omitempty"`
	Result    *probe.DNSResult `json:"result"`
}

// DNS resolves a name.
func (s *Service) DNS(ctx context.Context, spec probe.DNSSpec) *DNSRun {
	if spec.Checks && len(spec.ExpectedNS) == 0 {
		spec.ExpectedNS = s.assignedNS(spec.Name) // Cloudflare-assigned pair from the active customer's pull
	}
	res := probe.LookupDNS(ctx, spec)
	e := store.Entry{Kind: "dns", Title: "DNS " + res.Name, Target: res.Name, CreatedAt: res.StartedAt, Status: checksStatus(flagStatus(res.Flags), res.Checks)}
	parts := []string{fmt.Sprintf("%d IPs", len(res.Summary.IPs))}
	if res.Summary.CloudflareIPs {
		parts = append(parts, "Cloudflare-proxied")
	}
	if res.Summary.NSProvider != "" {
		parts = append(parts, "NS "+res.Summary.NSProvider)
	}
	if res.Summary.CNAMEProvider != "" {
		parts = append(parts, "CNAME "+res.Summary.CNAMEProvider)
	}
	if cs := checksSummary(res.Checks); cs != "" {
		parts = append(parts, cs)
	}
	if res.Error != "" {
		parts = append(parts, res.Error)
		e.Status = "bad"
	}
	e.Summary = strings.Join(parts, " · ")
	return &DNSRun{HistoryID: s.save(e, res), Result: res}
}

// MatrixRun is a WAF matrix plus history id.
type MatrixRun struct {
	HistoryID string              `json:"historyId,omitempty"`
	Result    *probe.MatrixResult `json:"result"`
}

// Matrix runs a client-variant matrix.
func (s *Service) Matrix(ctx context.Context, spec probe.MatrixSpec) *MatrixRun {
	res := probe.RunMatrix(s.tlsGate(ctx), spec)
	target := probe.Normalize(spec.Base).URL
	e := store.Entry{Kind: "matrix", Title: "403 matrix " + target, Target: target, CreatedAt: res.StartedAt, Status: flagStatus(res.Flags)}
	var parts []string
	for k, v := range res.ByStatus {
		parts = append(parts, fmt.Sprintf("%s×%d", k, v))
	}
	sort.Strings(parts)
	blocked := 0
	for _, r := range res.Rows {
		if r.Block != nil && r.Block.Blocked {
			blocked++
		}
	}
	e.Summary = fmt.Sprintf("%d variants · %d blocked · %s", len(res.Rows), blocked, strings.Join(parts, " "))
	return &MatrixRun{HistoryID: s.save(e, res), Result: res}
}

// CompareRun is a side-by-side comparison plus history id.
type CompareRun struct {
	HistoryID string               `json:"historyId,omitempty"`
	Result    *probe.CompareResult `json:"result"`
}

// Compare runs two requests side by side.
func (s *Service) Compare(ctx context.Context, spec probe.CompareSpec) *CompareRun {
	res := probe.Compare(s.tlsGate(ctx), spec)
	res.A.Curl = curlcmd.Export(res.A.Spec, curlcmd.ExportOptions{})
	res.B.Curl = curlcmd.Export(res.B.Spec, curlcmd.ExportOptions{})
	target := probe.Normalize(spec.A).URL
	e := store.Entry{Kind: "compare", Title: "Compare " + target, Target: target, CreatedAt: res.StartedAt, Status: flagStatus(res.Flags)}
	sa, sb := "ERR", "ERR"
	if h := res.A.Final(); h != nil && h.Status > 0 {
		sa = fmt.Sprint(h.Status)
	}
	if h := res.B.Final(); h != nil && h.Status > 0 {
		sb = fmt.Sprint(h.Status)
	}
	diff := 0
	for _, h := range res.Headers {
		if h.State != "same" && !(h.Volatile && h.State == "diff") {
			diff++
		}
	}
	e.Summary = fmt.Sprintf("%s: %s · %s: %s · %d meaningful header differences", res.LabelA, sa, res.LabelB, sb, diff)
	return &CompareRun{HistoryID: s.save(e, res), Result: res}
}

// TraceRun is a /cdn-cgi/trace result plus history id.
type TraceRun struct {
	HistoryID string             `json:"historyId,omitempty"`
	Result    *probe.TraceResult `json:"result"`
}

// Trace fetches /cdn-cgi/trace.
func (s *Service) Trace(ctx context.Context, spec probe.TraceSpec) *TraceRun {
	res := probe.CFTrace(ctx, spec)
	e := store.Entry{Kind: "trace", Title: "Trace " + res.URL, Target: res.URL, CreatedAt: res.StartedAt, Status: "ok"}
	var parts []string
	for _, f := range res.Fields {
		switch f.Name {
		case "colo", "http", "tls", "loc", "warp", "kex":
			parts = append(parts, f.Name+"="+f.Value)
		}
	}
	if res.Error != "" {
		parts = append(parts, res.Error)
		e.Status = "bad"
	}
	e.Summary = strings.Join(parts, " · ")
	return &TraceRun{HistoryID: s.save(e, res), Result: res}
}

// SuiteRun is a suite execution plus history id.
type SuiteRun struct {
	HistoryID string     `json:"historyId,omitempty"`
	Result    *suite.Run `json:"result"`
}

// RunSuite executes a stored suite by id.
func (s *Service) RunSuite(ctx context.Context, id string) (*SuiteRun, error) {
	su, err := s.Store.GetSuite(id)
	if err != nil {
		return nil, err
	}
	return s.RunSuiteValue(ctx, *su), nil
}

// RunSuiteValue executes a suite that may not be saved.
func (s *Service) RunSuiteValue(ctx context.Context, su suite.Suite) *SuiteRun {
	run := suite.Execute(s.tlsGate(ctx), su)
	st := "ok"
	if run.Failed > 0 {
		st = "bad"
	}
	e := store.Entry{Kind: "suite", Title: "Suite " + su.Name, Target: su.ID, CreatedAt: run.StartedAt, Status: st,
		Summary: fmt.Sprintf("%d passed · %d failed · %d skipped · %.0fms", run.Passed, run.Failed, run.Skipped, run.DurationMs)}
	return &SuiteRun{HistoryID: s.save(e, run), Result: run}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
