package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/view"
)

// addDNSTools registers the DNS takeover check.
func addDNSTools(s *mcp.Server, svc *service.Service) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(true)}

	mcp.AddTool(s, &mcp.Tool{Name: "dns_takeover_check", Annotations: ro,
		Description: "Dangling CNAME / subdomain-takeover check. Takes the CNAME records from the active (or given) customer's pulled Cloudflare DNS — the default when no names are given — and/or explicit hostnames, and resolves each target on a takeover-prone platform (S3, CloudFront, Azure, Heroku, GitHub Pages, Netlify, Fastly, Pantheon, Shopify, Zendesk, Ghost, Read the Docs, Bitbucket, WP Engine, …; claim status per can-i-take-over-xyz). NXDOMAIN targets are flagged; for live targets at most ONE HTTP GET per hostname matches the platform's 'no such bucket/app' page. Findings: candidate (bad: claimable), possible (warn: claimable in some cases), dangling (target gone; platform blocks re-claiming, or an unknown platform with all=true), live, error. Each finding has the detail and fix (delete the CNAME or recreate the resource). Recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in service.TakeoverRequest) (*mcp.CallToolResult, any, error) {
			run, err := svc.DNSTakeover(ctx, in)
			if err != nil {
				return nil, nil, err
			}
			r := run.Result
			// Healthy records are only counted, to keep the reply small.
			var notable []probe.TakeoverFinding
			for _, f := range r.Findings {
				if f.Level != "ok" {
					notable = append(notable, f)
				}
			}
			return nil, map[string]any{"historyId": run.HistoryID, "customer": run.Customer, "counts": r.Counts,
				"flags": view.FlagTexts(r.Flags), "findings": notable, "error": r.Error}, nil
		})
}
