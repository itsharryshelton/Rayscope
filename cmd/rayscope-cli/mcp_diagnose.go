package main

import (
	"context"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/diagnose"
	"github.com/itsharryshelton/rayscope/internal/service"
)

type diagnoseArgs struct {
	Host         string   `json:"host" jsonschema:"hostname or URL served through Cloudflare, e.g. www.example.com or https://www.example.com/api"`
	OriginIPs    []string `json:"originIps,omitempty" jsonschema:"origin IPs to probe directly; if omitted, taken from the active (or given) customer's pulled DNS (A/AAAA records and in-account CNAMEs)"`
	Path         string   `json:"path,omitempty" jsonschema:"request path, default / (or the URL's path)"`
	SSLMode      string   `json:"sslMode,omitempty" jsonschema:"the zone's SSL/TLS mode: off, flexible, full, strict (= Full (strict)) or origin_pull (= Strict, SSL-only origin pull, Enterprise). Defaults to the customer's pulled zone setting; unknown otherwise (every mode is still assessed)"`
	SlowSeconds  int      `json:"slowSeconds,omitempty" jsonschema:"how long to wait for the origin's response when timing it, seconds; default 30, max 125 (Cloudflare's 524 limit)"`
	Customer     string   `json:"customer,omitempty" jsonschema:"customer id for pulled DNS / zone settings; defaults to the active customer"`
	FromCustomer bool     `json:"fromCustomer,omitempty" jsonschema:"add the customer's DNS origin IPs even when originIps is given"`
}

func addDiagnoseTools(s *mcp.Server, svc *service.Service) {
	mcp.AddTool(s, &mcp.Tool{Name: "diagnose_origin", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(true)},
		Description: "One-pass diagnosis of Cloudflare 52x origin errors (520-526, 530) plus an SSL/TLS mode predictor. Requests https://host/path at the edge (status, Cloudflare error code, Ray ID, colo), then for each origin IP: TCP connect to :443 and :80 (refused → 521, timeout → 522, no route → 523), a TLS handshake with SNI=host (fail → 525) and the certificate judged as Full (strict) does (expired / not yet valid / wrong host / self-signed / publicly trusted or Cloudflare Origin CA, days left → 526), plain HTTP :80 with Cloudflare's X-Forwarded-Proto/CF-Visitor headers (redirect to https → Flexible redirect loop), and a timed HTTPS GET (TTFB vs the 125 s Proxy Read Timeout → 524). Returns verdicts (level ok/info/warn/bad, code, title, detail, evidence, fix; worst first after the edge and mode summary), modes[] (off/flexible/full/strict/origin_pull: works yes/risk/unknown/no with the expected error; current = the zone's mode), per-origin one-line checks and notes. Direct checks run from this machine, not Cloudflare's network: an origin firewalled to Cloudflare's ranges legitimately times out or refuses here — say so rather than claiming a 521/522. Each probe is also recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in diagnoseArgs) (*mcp.CallToolResult, any, error) {
			spec := diagnose.Spec{Host: in.Host, OriginIPs: in.OriginIPs, Path: in.Path, SSLMode: in.SSLMode,
				SlowMs: in.SlowSeconds * 1000, Customer: strings.TrimSpace(in.Customer), FromCustomer: in.FromCustomer}
			if _, err := diagnose.Normalize(spec); err != nil {
				return nil, nil, err
			}
			run := svc.Diagnose(ctx, spec)
			return nil, run.Result.Compact(run.HistoryID), nil
		})
}
