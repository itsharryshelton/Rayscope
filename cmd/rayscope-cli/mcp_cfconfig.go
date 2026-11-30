package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/service"
)

type cfAuditArgs struct {
	Customer string `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Severity string `json:"severity,omitempty" jsonschema:"only return findings at least this severe: bad, warn or info (default info = all)"`
}

type cfDiffArgs struct {
	Customer string `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Against  string `json:"against,omitempty" jsonschema:"archived snapshot name to compare with (from versions in a previous cf_diff result); default the previous pull"`
}

func addCFConfigTools(s *mcp.Server, svc *service.Service) {
	local := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(false)}
	customer := func(id string) (string, error) {
		if id = strings.TrimSpace(id); id == "" {
			id = svc.Store.ActiveCustomer()
		}
		if id == "" {
			return "", fmt.Errorf("no customer given and none active; call list_customers then set_active_customer, or pass customer")
		}
		return id, nil
	}

	mcp.AddTool(s, &mcp.Tool{Name: "cf_audit", Annotations: local,
		Description: "Audit the customer's pulled Cloudflare configuration (stored snapshot, no network) and return findings {id, severity bad|warn|info, zone, host, title, detail, fix, docsUrl}, worst first: SSL mode, minimum TLS, Always Use HTTPS, Authenticated Origin Pulls vs origin IPs in DNS, DNS-only records publishing origin IPs or sensitive names, managed WAF ruleset deployment (plan-aware), catch-all or disabled custom rules, risky Page Rules, certificate packs expiring/stuck, failing custom hostnames, unhealthy LB pools, Tunnels down, DNSSEC pending, Development Mode. Only what was pulled is judged — run cf_pull with full=true first for the complete audit; unread areas come back as 'not-checked' info findings. Recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfAuditArgs) (*mcp.CallToolResult, any, error) {
			id, err := customer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			run, err := svc.CFAudit(id)
			if err != nil {
				return nil, nil, err
			}
			r := run.Result
			findings := r.Findings
			if rank := map[string]int{"bad": 0, "warn": 1}; in.Severity == "bad" || in.Severity == "warn" {
				findings = findings[:0:0]
				for _, f := range r.Findings {
					if v, ok := rank[f.Severity]; ok && v <= rank[in.Severity] {
						findings = append(findings, f)
					}
				}
			}
			return nil, map[string]any{"historyId": run.HistoryID, "customer": r.Customer, "pulledAt": r.PulledAt, "fullPull": r.Full,
				"zones": r.Zones, "counts": r.Counts, "findings": findings}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_diff", Annotations: local,
		Description: "What changed in the customer's Cloudflare configuration between the last two pulls (stored snapshots, no network): zones, DNS records (matched by id, then type+name+content), settings, Authenticated Origin Pulls, rules (by id: expression/action/enabled), page rules, Workers routes, load balancers, certificate packs, custom hostnames, DNSSEC, Tunnel and pool health. Each change has kind, op (added|removed|changed), zone, item, before, after and level warn when it weakens security or availability. notCompared lists sections only one pull could read. versions lists the archived pulls (last 5) to pass as 'against'. Recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfDiffArgs) (*mcp.CallToolResult, any, error) {
			id, err := customer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			run, err := svc.CFDiff(id, in.Against, true)
			if err != nil {
				return nil, nil, err
			}
			out := map[string]any{"historyId": run.HistoryID, "result": run.Result}
			if d := run.Result.Diff; d != nil {
				out["summary"] = d.Summary()
			}
			return nil, out, nil
		})
}
