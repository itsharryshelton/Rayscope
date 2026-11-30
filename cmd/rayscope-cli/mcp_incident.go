package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/service"
)

type cfChangesArgs struct {
	Customer   string `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Zone       string `json:"zone,omitempty" jsonschema:"zone name, zone id or a hostname in it; empty = the whole account"`
	SinceHours int    `json:"sinceHours,omitempty" jsonschema:"how far back to look, in hours; default 24, max 2160 (90 days)"`
	Limit      int    `json:"limit,omitempty" jsonschema:"most entries to return, newest first; default 100, max 500"`
}

type cfRayBatchArgs struct {
	RayIDs   []string `json:"rayIds" jsonschema:"up to 25 Ray IDs (each may also be a comma/newline-separated list), e.g. [\"8f1a2b3c4d5e6f70-LHR\", \"8f1a2b3c4d5e6f71-LHR\"]"`
	Zone     string   `json:"zone,omitempty" jsonschema:"zone name, zone id or a hostname in it; optional when the customer has one zone or an account id"`
	Customer string   `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	Hours    int      `json:"hours,omitempty" jsonschema:"how far back to search HTTP analytics, in hours; default 168, max 720"`
}

type cfTraceArgs struct {
	Customer      string            `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer"`
	URL           string            `json:"url" jsonschema:"absolute http(s) URL whose host is in one of the customer's zones"`
	Method        string            `json:"method,omitempty" jsonschema:"GET (default), HEAD, POST, PUT, PATCH, DELETE or OPTIONS"`
	Protocol      string            `json:"protocol,omitempty" jsonschema:"HTTP/1.0, HTTP/1.1 (default), HTTP/2 or HTTP/3"`
	Headers       map[string]string `json:"headers,omitempty" jsonschema:"request headers (allowed: user-agent, accept, accept-language, accept-encoding, referer, origin, content-type, x-requested-with, cache-control, pragma, dnt, upgrade-insecure-requests, sec-fetch-*, sec-ch-ua*); no cookies or credentials"`
	UserAgent     string            `json:"userAgent,omitempty" jsonschema:"UA preset key (see ua_presets) or a raw User-Agent; sets the user-agent header"`
	Country       string            `json:"country,omitempty" jsonschema:"visitor country, 2-letter ISO code, e.g. GB"`
	BotScore      int               `json:"botScore,omitempty" jsonschema:"bot score 1-99 to simulate (1 = automated)"`
	SkipChallenge bool              `json:"skipChallenge,omitempty" jsonschema:"evaluate as if challenges were passed"`
}

func addIncidentTools(s *mcp.Server, svc *service.Service) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(true)}
	customer := func(id string) (string, error) {
		if strings.TrimSpace(id) == "" {
			id = svc.Store.ActiveCustomer()
		}
		if id == "" {
			return "", errors.New("no customer given and none active; call list_customers then set_active_customer, or pass customer")
		}
		return id, nil
	}

	mcp.AddTool(s, &mcp.Tool{Name: "cf_changes", Annotations: ro,
		Description: "What changed recently in a customer's Cloudflare account: the account audit log (Audit Logs v2, falling back to the legacy API), newest first, optionally for one zone. Each entry has time, actor (email / API token name, dash or API), action, resource/product, zone and an old→new value summary (secrets redacted); security=true marks WAF/ruleset/firewall/rate-limit/bot/security-setting changes, which can start blocking traffic. Read-only (GET). source.status says unavailable with the permission needed when the token can't read audit logs. Recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfChangesArgs) (*mcp.CallToolResult, any, error) {
			id, err := customer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			hours := in.SinceHours
			if hours <= 0 {
				hours = 24
			}
			limit := in.Limit
			if limit <= 0 {
				limit = 100
			}
			run, err := svc.CFChanges(ctx, id, in.Zone, time.Duration(hours)*time.Hour, limit)
			if err != nil {
				return nil, nil, err
			}
			return nil, run, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_ray_batch", Annotations: ro,
		Description: "Look up several Cloudflare Ray IDs at once (max 25, three at a time) in a customer's account, sharing zone resolution. Returns one summary row per ray — colo, time, method/host/path, edge and origin status, verdict outcome, and the rule (ruleSource: logs = named by a log; likely = the one candidate whose expression mentions the request; candidates = only a count) — plus counts by outcome. Each ray is also its own history entry (rows[].historyId; read it with get_history for the full cf_ray detail). Skips the audit log and simulation per ray: use cf_changes / cf_request_trace."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfRayBatchArgs) (*mcp.CallToolResult, any, error) {
			id, err := customer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			run, err := svc.CFRayBatch(ctx, id, service.RayOptions{Zone: in.Zone, Hours: in.Hours}, in.RayIDs)
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"historyId": run.HistoryID, "summary": run.Result.Summary(), "result": run.Result}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_request_trace", Annotations: ro,
		Description: "Simulate a request through one of the customer's zones with Cloudflare's request tracer (Cloudflare Trace): which rules match, phase by phase, and whether it would be blocked, challenged or redirected — against the zone's CURRENT configuration, which may differ from when a past request was made. A simulation: nothing is sent to the origin and no configuration changes (Cloudflare classes it as Request Tracer Read). The URL host must be in the customer's zones; only typed fields are sent (method, protocol, allow-listed headers, country, bot score, skip-challenge). Use it to confirm a cf_ray candidate rule, or to test a fix's expression before deploying. Recorded in history."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cfTraceArgs) (*mcp.CallToolResult, any, error) {
			id, err := customer(in.Customer)
			if err != nil {
				return nil, nil, err
			}
			req := cfcli.TraceRequest{URL: in.URL, Method: in.Method, Protocol: in.Protocol, Country: in.Country, BotScore: in.BotScore, SkipChallenge: in.SkipChallenge}
			for k, v := range in.Headers {
				req.Headers = append(req.Headers, cfcli.TraceHeader{Name: k, Value: v})
			}
			if in.UserAgent != "" {
				req.Headers = append(req.Headers, cfcli.TraceHeader{Name: "user-agent", Value: uaValue(in.UserAgent)})
			}
			run, err := svc.CFRequestTrace(ctx, id, req)
			if err != nil {
				return nil, nil, err
			}
			r := run.Result
			type phase struct {
				Name    string `json:"name"`
				Matched bool   `json:"matched"`
				Steps   int    `json:"steps"`
			}
			var phases []phase
			for _, st := range r.Steps {
				phases = append(phases, phase{Name: cfcli.TracePhaseName(st.Phase), Matched: st.Matched, Steps: len(st.Steps)})
			}
			return nil, map[string]any{"historyId": run.HistoryID, "outcome": r.Outcome, "title": r.Title, "acting": r.Acting,
				"matched": r.Matched, "phases": phases, "zone": r.Zone, "request": r.Request, "note": r.Note,
				"source": r.Source, "error": r.Error}, nil
		})
}

// uaValue maps a preset key to its User-Agent; anything else is taken as-is.
func uaValue(ua string) string {
	for _, h := range headersFrom(nil, ua) {
		if strings.EqualFold(h.Name, "User-Agent") {
			return h.Value
		}
	}
	return ua
}
