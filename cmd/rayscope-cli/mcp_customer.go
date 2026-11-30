package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/nmap"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/view"
)

type setCustomerArgs struct {
	ID string `json:"id" jsonschema:"customer id (from list_customers); empty string clears the active customer"`
}

type cfPullArgs struct {
	Customer string `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Settings bool   `json:"settings,omitempty" jsonschema:"also read zone origin-protection settings (SSL mode, min TLS, Authenticated Origin Pulls); slower"`
	Full     bool   `json:"full,omitempty" jsonschema:"cf_pull only: full config — settings plus rules per phase, page rules, Workers routes, load balancers + pool health, Tunnels, certificate packs, custom hostnames, DNSSEC, bot management; slowest. Then run cf_audit."`
}

type cfGetArgs struct {
	Customer string   `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Args     []string `json:"args" jsonschema:"cf command and flags as a token list, e.g. [\"waf\",\"packages\",\"list\",\"--zone\",\"example.com\"]. Must be a read-only (GET) command; verified via --dry-run before running."`
}

type cfRayArgs struct {
	RayID    string `json:"rayId" jsonschema:"Ray ID from a Cloudflare error page or the cf-ray header, e.g. 8f1a2b3c4d5e6f70-LHR (the -COLO suffix is optional)"`
	Zone     string `json:"zone,omitempty" jsonschema:"zone name, zone id or a hostname in the zone; optional when the customer has one zone, or has an account id (then every zone's analytics is searched)"`
	Customer string `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Hours    int    `json:"hours,omitempty" jsonschema:"how far back to search HTTP analytics, in hours; default 168 (7 days), max 720"`
	WaitSec  int    `json:"waitSeconds,omitempty" jsonschema:"for a Ray ID from a request made in the last ~2 minutes: keep retrying every 15s for up to this many seconds (max 180) while it is not yet in analytics, which trails live traffic by ~30-90s"`
	Simulate bool   `json:"simulate,omitempty" jsonschema:"when analytics found the request but no log names the rule, replay it through Cloudflare's request tracer against the CURRENT config (simulation.confirms = candidate rules it matched)"`
	Changes  int    `json:"changesHours,omitempty" jsonschema:"account audit log window before the request, in hours; default 24, -1 to skip (changes[] in the result)"`
}

type exposureArgs struct {
	Host      string   `json:"host" jsonschema:"Cloudflare-fronted hostname, e.g. www.example.com"`
	OriginIPs []string `json:"originIps,omitempty" jsonschema:"candidate origin IPs to test directly; if omitted and a customer is active, the non-Cloudflare A/AAAA IPs from its pulled DNS are used"`
	Path      string   `json:"path,omitempty" jsonschema:"request path, default /"`
	Customer  string   `json:"customer,omitempty" jsonschema:"customer id to source candidate IPs from; defaults to the active customer"`
}

func addCustomerTools(s *mcp.Server, svc *service.Service) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(true)}
	local := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(false)}

	resolveCustomer := func(id string) (string, error) {
		if strings.TrimSpace(id) == "" {
			id = svc.Store.ActiveCustomer()
		}
		if id == "" {
			return "", fmt.Errorf("no customer given and none active; call list_customers then set_active_customer, or pass customer")
		}
		return id, nil
	}

	mcp.AddTool(s, &mcp.Tool{Name: "list_customers", Annotations: local,
		Description: "List engagement customers: id, name, cf auth profile, account id, zones in scope, last Cloudflare pull summary. The active customer (marked) tags every run and scopes cf_pull / origin_exposure / port_scan."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			cs, err := svc.Store.ListCustomers()
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"active": svc.Store.ActiveCustomer(), "customers": cs}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "active_customer", Annotations: local,
		Description: "Show the active customer (the one tagging runs) and its last pull summary."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			id := svc.Store.ActiveCustomer()
			if id == "" {
				return nil, map[string]any{"active": nil}, nil
			}
			c, err := svc.Store.GetCustomer(id)
			if err != nil {
				return nil, map[string]any{"active": id, "error": err.Error()}, nil
			}
			return nil, map[string]any{"active": c}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "set_active_customer", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
		Description: "Set (or clear, with an empty id) the active customer. Runs you make afterwards are tagged with it and show under that customer in the app."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in setCustomerArgs) (*mcp.CallToolResult, any, error) {
			if err := svc.Store.SetActiveCustomer(strings.TrimSpace(in.ID)); err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"active": svc.Store.ActiveCustomer()}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_pull", Annotations: ro,
		Description: "Pull a customer's Cloudflare account via the cf CLI (read-only): zones, all DNS records (with proxied flag and origin IPs in record content) and, with settings=true, origin-protection settings. Stored per customer and shown in the app. Returns the snapshot plus originCandidates (hostnames whose A/AAAA records expose a non-Cloudflare IP)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfPullArgs) (*mcp.CallToolResult, any, error) {
			id, err := resolveCustomer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			pr, err := svc.CFPullWith(ctx, id, service.PullOptions{Settings: in.Settings, Full: in.Full})
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"historyId": pr.HistoryID, "summary": pr.Customer.Summary,
				"snapshot": pr.Snapshot, "originCandidates": pr.Snapshot.OriginCandidates(svc.EdgePrefixes(id)...), "diff": pr.Diff}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_data", Annotations: local,
		Description: "Return the stored Cloudflare snapshot for a customer (from the last cf_pull) plus originCandidates. Does not hit the network."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfPullArgs) (*mcp.CallToolResult, any, error) {
			id, err := resolveCustomer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			snap, err := svc.CFData(id)
			if err != nil {
				return nil, nil, err
			}
			if snap == nil {
				return nil, map[string]any{"snapshot": nil, "note": "no pull yet; run cf_pull"}, nil
			}
			return nil, map[string]any{"snapshot": snap, "originCandidates": snap.OriginCandidates(svc.EdgePrefixes(id)...)}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_get", Annotations: ro,
		Description: "Run an arbitrary READ-ONLY cf CLI command for a customer and return its JSON. The command is verified with --dry-run first and rejected unless it is a GET to api.cloudflare.com. Use cf's own `cf cli search` offline to find command names; pass them here as a token list without the leading 'cf'."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfGetArgs) (*mcp.CallToolResult, any, error) {
			id, err := resolveCustomer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			dr, out, err := svc.CFGet(ctx, id, in.Args)
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"request": dr, "result": json.RawMessage(out)}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_ray", Annotations: ro,
		Description: "Look up a Cloudflare Ray ID in a customer's account through the cf CLI (read-only) and explain what happened to that request: blocked, challenged, rate limited (and by which rule), a Cloudflare 52x origin error, or the origin's own status. Reads HTTP analytics (events.httpRequests, all plans), Logpull (Enterprise) and Log Explorer http_requests + firewall_events (add-on); fetches the definitions (expression, action, rate limit) of rules the logs name; when no log names one, lists the zone's enabled rules with the same action as candidates; plus Security Level, Browser Integrity Check and Bot Fight Mode. Each source reports found / not_found / unavailable (plan or token permission) / error with a hint. Recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfRayArgs) (*mcp.CallToolResult, any, error) {
			id, err := resolveCustomer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			wait := min(max(in.WaitSec, 0), 180)
			opts := service.RayOptions{RayID: in.RayID, Zone: in.Zone, Hours: in.Hours, Simulate: in.Simulate, ChangesBeforeHours: in.Changes}
			run, err := svc.CFRayWaitWith(ctx, id, opts, time.Duration(wait)*time.Second)
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"historyId": run.HistoryID, "result": run.Result, "flags": view.FlagTexts(run.Result.Flags)}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "origin_exposure", Annotations: ro,
		Description: "Check whether a Cloudflare-fronted host can be reached directly, bypassing the edge. Characterises the edge, then connects to each candidate origin IP with the correct Host/SNI over HTTPS :443 and plain HTTP :80 (per-port results in origins[].ports) and compares. Verdict per IP: exposed (serves the site off-Cloudflare — WAF/bot-management bypassable), reachable (no direct HTTPS, but plain HTTP :80 answers with other content, e.g. a parking page — not locked to Cloudflare), inconclusive (direct HTTPS answers but doesn't clearly match the site), unreachable (no HTTP response on :443 or :80 from here — doesn't by itself prove an allow-list), protected, or cloudflare (that IP is the edge). Defensive: use it to prove an origin needs locking to Cloudflare IPs / Authenticated Origin Pulls / a Tunnel."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in exposureArgs) (*mcp.CallToolResult, any, error) {
			ips := in.OriginIPs
			var edge []string // the customer's BYOIP / Magic Transit / Spectrum prefixes count as edge
			if id, _ := resolveCustomer(in.Customer); id != "" {
				if c, err := svc.Store.GetCustomer(id); err == nil {
					edge = append([]string{}, c.EdgePrefixes...) // non-nil: this customer's, not the active one's
				}
				if snap, _ := svc.CFData(id); snap != nil && len(ips) == 0 {
					for _, c := range snap.OriginCandidates(svc.EdgePrefixes(id)...) {
						if strings.EqualFold(c.Host, in.Host) {
							ips = append(ips, c.IPs...)
						}
					}
					if len(ips) == 0 {
						ips = snap.AllOriginIPs(svc.EdgePrefixes(id)...)
					}
				}
			}
			run := svc.ExposureRun(ctx, exposure.Spec{Host: in.Host, OriginIPs: ips, Path: in.Path, EdgePrefixes: edge})
			return nil, map[string]any{"historyId": run.HistoryID, "result": run.Result}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "port_scan", Annotations: ro,
		Description: "Run an nmap TCP connect scan (no admin) of the given targets (IPs, hostnames or small CIDRs). Profiles: web, common (default), top100, top1000, full; or explicit ports. Optional service/version detection and a fixed set of safe NSE scripts (ssl-cert, http-title, ssl-enum-ciphers…). Open ports are risk-tagged (data stores, RDP/WinRM, container APIs, directly-reachable web ports). Only scan systems the user is authorised to test."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in nmap.Spec) (*mcp.CallToolResult, any, error) {
			run := svc.NmapRun(ctx, in)
			return nil, map[string]any{"historyId": run.HistoryID, "command": run.Result.Command,
				"nmapVersion": run.Result.NmapVersion, "hosts": run.Result.Hosts,
				"flags": view.FlagTexts(run.Result.Flags), "error": run.Result.Error}, nil
		})
}
