package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/har"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/report"
	"github.com/itsharryshelton/rayscope/internal/service"
)

type harImportArgs struct {
	Path       string  `json:"path" jsonschema:"absolute path to a .har or .json file exported from browser DevTools (Network panel → Export HAR); max 50 MB"`
	SlowMs     float64 `json:"slowMs,omitempty" jsonschema:"wait (time to first byte) in ms above which a request counts as slow; default 1000"`
	AllEntries bool    `json:"allEntries,omitempty" jsonschema:"also return every request (compact, up to 500), not just the notable ones"`
	Headers    bool    `json:"headers,omitempty" jsonschema:"include the sanitised request/response headers of the notable requests"`
}

type buildReportArgs struct {
	IDs             []string `json:"ids,omitempty" jsonschema:"history entry ids to include; when empty the customer / since / until filter selects entries"`
	Customer        string   `json:"customer,omitempty" jsonschema:"customer id; defaults to the active customer when no ids are given; 'all' for every customer"`
	Since           string   `json:"since,omitempty" jsonschema:"start of the period: 7d, 24h, 90m, a date (2026-11-01) or RFC 3339; default 7d"`
	Until           string   `json:"until,omitempty" jsonschema:"end of the period, same formats; default now"`
	Title           string   `json:"title,omitempty"`
	RedactOriginIPs *bool    `json:"redactOriginIps,omitempty" jsonschema:"replace every non-Cloudflare IP with origin-1, origin-2…; default true. Only turn off for internal use."`
	Save            bool     `json:"save,omitempty" jsonschema:"also save the report in the Rayscope data directory's reports folder (never anywhere else) and record it in history"`
	SaveFormat      string   `json:"saveFormat,omitempty" jsonschema:"format of the saved file: md (default) or html (standalone page, no scripts)"`
	Limit           int      `json:"limit,omitempty" jsonschema:"most entries to include (newest kept), max 200"`
}

// harEntryView is the compact per-request shape for agents.
type harEntryView struct {
	Index           int              `json:"i"`
	Method          string           `json:"method"`
	URL             string           `json:"url"`
	Status          int              `json:"status"`
	ResourceType    string           `json:"resourceType,omitempty"`
	CDN             string           `json:"cdn,omitempty"`
	RayID           string           `json:"rayId,omitempty"`
	Colo            string           `json:"colo,omitempty"`
	CacheStatus     string           `json:"cacheStatus,omitempty"`
	Mitigated       string           `json:"mitigated,omitempty"`
	Block           *probe.BlockInfo `json:"block,omitempty"`
	Title           string           `json:"title,omitempty"`
	Error           string           `json:"error,omitempty"`
	ServerIP        string           `json:"serverIp,omitempty"`
	ServerIsCF      bool             `json:"serverIsCloudflare,omitempty"`
	WaitMs          float64          `json:"waitMs"`
	TotalMs         float64          `json:"totalMs"`
	Why             []string         `json:"why,omitempty"` // blocked | origin_error | error | slow
	RequestHeaders  []probe.Header   `json:"requestHeaders,omitempty"`
	ResponseHeaders []probe.Header   `json:"responseHeaders,omitempty"`
}

func harEntryOf(e *har.Entry, headers bool) harEntryView {
	v := harEntryView{Index: e.Index, Method: e.Method, URL: e.URL, Status: e.Status, ResourceType: e.ResourceType, CDN: e.CDN, RayID: e.RayID,
		Colo: e.Colo, CacheStatus: e.CacheStatus, Mitigated: e.Mitigated, Block: e.Block, Title: e.Title, Error: e.Error,
		ServerIP: e.ServerIP, ServerIsCF: e.ServerIsCF, WaitMs: e.Timings.Wait, TotalMs: e.Timings.Total}
	if headers {
		v.RequestHeaders, v.ResponseHeaders = e.RequestHeaders, e.ResponseHeaders
	}
	return v
}

// harCompact is the agent / --json view of an import: summary, notable
// requests (blocked, 52x, failed, slow) and optionally every request.
func harCompact(run *service.HARRun, all bool) map[string]any {
	return harCompactOpts(run.HistoryID, run.Result, all, false)
}

func harCompactOpts(historyID string, r *har.Result, all, headers bool) map[string]any {
	s := r.Summary
	why := map[int][]string{}
	var order []int
	mark := func(idx []int, tag string) {
		for _, i := range idx {
			if _, ok := why[i]; !ok {
				order = append(order, i)
			}
			why[i] = append(why[i], tag)
		}
	}
	mark(s.Blocked, "blocked")
	mark(s.OriginErrors, "origin_error")
	mark(s.Errors, "error")
	mark(s.Slow, "slow")
	notable := []harEntryView{}
	sort.Ints(order)
	for _, i := range order {
		if len(notable) >= 100 {
			break
		}
		if e := r.ByIndex(i); e != nil {
			v := harEntryOf(e, headers)
			v.Why = why[i]
			notable = append(notable, v)
		}
	}
	out := map[string]any{
		"historyId": historyID, "name": r.Name, "creator": r.Creator, "startedAt": r.StartedAt, "durationMs": r.DurationMs,
		"totalInFile": r.TotalInFile, "truncated": r.Truncated, "slowMs": r.SlowMs, "warnings": r.Warnings, "redactions": r.Redactions,
		"summary": map[string]any{
			"requests": s.Requests, "byStatus": s.ByStatus, "hosts": s.Hosts, "cdns": s.CDNs, "blocked": len(s.Blocked), "challenged": s.Challenged,
			"originErrors": len(s.OriginErrors), "errors": len(s.Errors), "slow": len(s.Slow), "cloudflareIps": s.CloudflareIPs, "rays": s.Rays,
		},
		"notable": notable,
		"note":    "Secrets were removed on import (cookies, credentials, sensitive query values, all bodies). Look a Ray ID up with cf_ray.",
	}
	if all {
		entries := []harEntryView{}
		for i := range r.Entries {
			if i >= 500 {
				out["entriesTruncated"] = true
				break
			}
			entries = append(entries, harEntryOf(&r.Entries[i], false))
		}
		out["entries"] = entries
	}
	return out
}

// harHistoryView compacts a stored "har" entry for get_history.
func harHistoryView(data json.RawMessage) any {
	var r har.Result
	if json.Unmarshal(data, &r) != nil {
		return nil
	}
	return harCompactOpts("", &r, false, false)
}

func addHARReportTools(s *mcp.Server, svc *service.Service) {
	// Both only add history entries / files in the data directory.
	writesLocal := &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)}

	mcp.AddTool(s, &mcp.Tool{Name: "har_import", Annotations: writesLocal,
		Description: "Import a HAR file the user exported from browser DevTools (Chrome/Edge/Firefox) and analyse every request offline: CDN, Cloudflare Ray ID + colo, cache status, block/challenge detection (cf-mitigated, 1xxx, block pages), Cloudflare 52x origin errors, failed and slow requests, and the unique Ray IDs with their requests. Secrets are stripped before anything is stored or returned (cookies, auth headers, API keys, tokens in URLs, request and response bodies). Saved to history (kind har). Only .har/.json files up to 50 MB."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in harImportArgs) (*mcp.CallToolResult, any, error) {
			p := strings.TrimSpace(in.Path)
			if p == "" {
				return nil, nil, fmt.Errorf("path is required")
			}
			data, err := readHARFile(filepath.Clean(p))
			if err != nil {
				return nil, nil, err
			}
			run, err := svc.ImportHARWith(data, p, har.Options{SlowMs: in.SlowMs})
			if err != nil {
				return nil, nil, err
			}
			return nil, harCompactOpts(run.HistoryID, run.Result, in.AllEntries, in.Headers), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "build_report", Annotations: writesLocal,
		Description: "Build a customer-facing report (Markdown) from Rayscope history: selected entry ids, or a customer + time range (default: the active customer, last 7 days). Per-run sections (request status/CDN/Ray/block, WAF matrix, edge-vs-origin diffs, Ray verdict + rule, origin-exposure verdicts, suite pass/fail, HAR findings), notes, and an appendix of Ray IDs. Every non-Cloudflare IP is replaced with origin-1, origin-2… by default (origin IPs are sensitive) and request secrets are scrubbed. Annotate entries with annotate_history first so findings appear in the report. save:true also writes it (md or html) to the data directory's reports folder."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in buildReportArgs) (*mcp.CallToolResult, any, error) {
			spec := service.ReportSpec{IDs: in.IDs, Customer: in.Customer, Since: in.Since, Until: in.Until, Title: in.Title,
				RedactOriginIPs: in.RedactOriginIPs, Limit: in.Limit, Format: "md"}
			switch {
			case strings.EqualFold(spec.Customer, "all"):
				spec.Customer = ""
			case spec.Customer == "" && len(spec.IDs) == 0:
				spec.Customer = svc.Store.ActiveCustomer()
			}
			saveFormat := report.NormaliseFormat(in.SaveFormat)
			spec.Save = in.Save && saveFormat == "md"
			run, err := svc.BuildReport(spec)
			if err != nil {
				return nil, nil, err
			}
			historyID, path := run.HistoryID, run.Result.Path
			if in.Save && saveFormat == "html" {
				hs := spec
				hs.Format, hs.Save = "html", true
				hrun, err := svc.BuildReport(hs)
				if err != nil {
					return nil, nil, err
				}
				historyID, path = hrun.HistoryID, hrun.Result.Path
			}
			r := run.Result
			return nil, map[string]any{
				"historyId": historyID, "path": path, "title": r.Title, "customer": r.Customer, "entries": r.Entries, "entryIds": r.EntryIDs,
				"rayIds": r.RayIDs, "originIpsRedacted": r.Redacted, "redactedIps": r.RedactedIPs, "from": r.From, "to": r.To,
				"warnings": r.Warnings, "markdown": r.Content,
			}, nil
		})
}
