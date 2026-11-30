package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
	"github.com/itsharryshelton/rayscope/internal/view"
)

const mcpInstructions = `Rayscope: HTTP / TLS / DNS / WAF testing toolkit for Cloudflare-style edge debugging.
Every run is saved to a history shared with the Rayscope desktop app, so the user sees what you ran.

Typical flows:
- "Why is X returning 403?" -> http_request, then waf_matrix to see which clients are blocked, read block.kind/code/source (edge vs origin) and cf-mitigated.
- "Is it Cloudflare or the origin?" -> compare_edge_origin with the origin IP; check headerDiffs and statuses.
- "Which colo / is it proxied?" -> http_request (rayId, colo) and cf_trace; dns_lookup for orange-cloud check.
- TLS issues -> tls_inspect with scanVersions/scanCiphers.
- "Zone stuck Pending / SERVFAIL / Universal SSL won't issue" -> dns_lookup with checks=true (delegation vs Cloudflare-assigned NS, lame NS, DNSSEC DS/DNSKEY, CAA, partial setup); read checks[] level/title/fix. Dangling CNAMEs -> dns_takeover_check (the active customer's pulled DNS by default).
- "Why isn't it cached / why BYPASS or DYNAMIC?" -> cache_check (sends the URL a few times and explains cf-cache-status, bypass causes and the effective edge TTL; bust=true shows the query string is part of the cache key).
- "Here's a HAR from the customer" -> har_import with the file path (cookies, auth headers and tokens are redacted on import): blocked/challenged requests, 52x, slow requests and Ray IDs; pass the Ray IDs to cf_ray_batch.
- "Write it up for the customer" -> build_report (Markdown from history entry ids, or a customer + time range; non-Cloudflare IPs become origin-N unless redactOriginIps=false).
- Review the user's tests -> list_history / get_history, then annotate_history with findings so they appear in the app.
- Regression checks -> save_suite / add_test then run_suite. Suites are visible and runnable in the app.

Customer / Cloudflare account work (the user links a Rayscope session to a customer):
- list_customers / set_active_customer: the active customer tags every run and scopes the tools below. active_customer shows the current one and its pulled summary.
- cf_pull: refresh the active customer's Cloudflare data (zones, DNS records, origin-protection settings) via the customer's cf CLI auth profile. cf_data reads the stored snapshot. cf_get runs an arbitrary READ-ONLY cf command (verified GET) for anything not pulled.
- "Review this customer's Cloudflare setup" -> cf_pull with full=true (rules, page rules, Workers routes, LB + pool health, Tunnels, certificate packs, custom hostnames, DNSSEC, bot management), then cf_audit: findings bad/warn/info with fix and docsUrl; 'not-checked' findings name areas the plan/token couldn't read — don't treat those as passing.
- "What changed since last time?" -> cf_diff: changes between the last two pulls (cf_pull also returns diff); level warn marks weakening changes (record un-proxied, SSL lowered, rule disabled, tunnel down). notCompared = sections only one pull could read.
- "A user got blocked / saw an error, here's the Ray ID" -> cf_ray with the ray ID (and zone). Read verdict (blocked / challenged / rate_limited / origin_error 52x / origin_status / edge_error), request, events and rules (rule definitions the logs name). On plans without Log Explorer/Logpull the rule isn't logged: candidates are the zone's rules with the same action (mentions = request values the expression names) — say they're candidates, not confirmed. sources[] says what each source returned and why one was unavailable. Analytics trails live traffic by ~30-90s: for a Ray ID from a request made just now, pass waitSeconds (e.g. 120) or call again after a minute before concluding not_found.
- cf_ray also returns changes: the account audit log from 24h before to 1h after the request (changesHours to widen; security=true entries changed WAF/rules/security settings) — "what changed before it broke". With simulate=true, when no log names the rule it replays the request through the request tracer: simulation.confirms lists candidates it matched. Say "matched by simulation against the current config", never "confirmed by logs".
- cf_changes: "what changed recently" without a Ray ID — the account audit log for the last sinceHours (default 24), optionally one zone.
- cf_ray_batch: several Ray IDs (max 25) → one summary row each (verdict, status, rule and whether a log named it); each ray is also its own history entry.
- cf_request_trace: simulate a URL (method, headers such as user-agent, country, bot score) through the zone's CURRENT rules with Cloudflare's request tracer — which rule would block/challenge it now. Nothing reaches the origin; no config changes. Use it to test whether a rule matches a request or to back up a cf_ray candidate.
- "If someone found the origin IP from historical DNS/CT, what would they see?" -> origin_exposure with the host and candidate IPs (cf_data's originCandidates lists A/AAAA IPs that aren't Cloudflare). It pins the host to each IP on HTTPS :443 and HTTP :80, keeps Host+SNI, and reports exposed / reachable (only :80 answers, other content) / inconclusive / unreachable (no answer from here — not proof of an allow-list) / cloudflare, with per-port results. Exposed = the origin answers off-Cloudflare, so WAF/bot-management/rate-limits are bypassable; fix by locking the origin firewall to Cloudflare ranges, enabling Authenticated Origin Pulls, or a Tunnel.
- port_scan: nmap TCP connect scan (no admin) of in-scope IPs/hosts. Flags data stores, RDP/WinRM, container APIs and web ports reachable directly. Only scan systems the user is authorised to test.
- "Site shows 521/522/523/524/525/526/530" or "will changing the SSL/TLS mode break it?" -> diagnose_origin with the host (origin IPs and the zone's SSL mode come from the active customer's pull, or pass originIps / sslMode). Read verdicts (worst first) and modes[] (which SSL/TLS modes would work). Direct checks run from this machine: timeouts/refusals can just mean the origin only admits Cloudflare's ranges — report them as such.
Tip: the UA presets change headers only. tlsProfile (chrome firefox safari ios edge) also sends that browser's TLS ClientHello (uTLS) and approximate HTTP/2 settings, and every TLS summary reports the JA4/JA3 actually sent (tls.client.ja4 — compare with cf.bot_management.ja4 in a Ray lookup). Browser profiles only run while the active customer owns the host (its zones): they are for testing that customer's own Bot Management, never for getting past anyone else's bot protection. "Is it the UA or the fingerprint?" -> waf_matrix with tlsProfiles ["go","chrome"]. httpVersion "3" sends HTTP/3 over QUIC (Go TLS only).`

type httpArgs struct {
	URL             string            `json:"url" jsonschema:"absolute URL (scheme optional, defaults to https)"`
	Method          string            `json:"method,omitempty" jsonschema:"HTTP method, default GET"`
	Headers         map[string]string `json:"headers,omitempty" jsonschema:"request headers; Host overrides the Host header"`
	Body            string            `json:"body,omitempty"`
	UserAgent       string            `json:"userAgent,omitempty" jsonschema:"UA preset key (curl chrome chrome-full firefox safari iphone googlebot bingbot claudebot gptbot python go wget empty) or a raw User-Agent string"`
	ResolveIP       string            `json:"resolveIp,omitempty" jsonschema:"connect to this IP for the URL host (curl --resolve), e.g. an origin IP"`
	SNI             string            `json:"sni,omitempty" jsonschema:"override TLS SNI"`
	HTTPVersion     string            `json:"httpVersion,omitempty" jsonschema:"auto, 1.1, 2 or 3 (HTTP/3 over QUIC)"`
	TLSProfile      string            `json:"tlsProfile,omitempty" jsonschema:"TLS fingerprint: go (default) or a browser ClientHello: chrome firefox safari ios edge. Browser profiles need an active customer that owns the host"`
	FollowRedirects bool              `json:"followRedirects,omitempty"`
	Insecure        bool              `json:"insecure,omitempty" jsonschema:"skip certificate verification"`
	TimeoutMs       int               `json:"timeoutMs,omitempty"`
	BodyChars       int               `json:"bodyChars,omitempty" jsonschema:"max response body chars returned (default 2000, -1 for none)"`
}

func headersFrom(m map[string]string, ua string) []probe.Header {
	var hs []probe.Header
	for k, v := range m {
		hs = append(hs, probe.Header{Name: k, Value: v})
	}
	if ua != "" {
		p := probe.FindUAPreset(ua)
		hs = append(hs, probe.Header{Name: "User-Agent", Value: p.UserAgent})
		hs = append(hs, p.Headers...)
	}
	return hs
}

func (a httpArgs) spec() probe.RequestSpec {
	return probe.RequestSpec{URL: a.URL, Method: a.Method, Headers: headersFrom(a.Headers, a.UserAgent), Body: a.Body,
		ResolveIP: a.ResolveIP, SNI: a.SNI, HTTPVersion: a.HTTPVersion, TLSProfile: a.TLSProfile, FollowRedirects: a.FollowRedirects, Insecure: a.Insecure, TimeoutMs: a.TimeoutMs}
}

type curlArgs struct {
	Command   string `json:"command" jsonschema:"full curl command line (bash, cmd or PowerShell style)"`
	BodyChars int    `json:"bodyChars,omitempty"`
}

type matrixArgs struct {
	URL          string            `json:"url"`
	UserAgents   []string          `json:"userAgents,omitempty" jsonschema:"preset keys or raw UAs; default curl chrome chrome-full googlebot python empty"`
	Methods      []string          `json:"methods,omitempty" jsonschema:"default GET"`
	HTTPVersions []string          `json:"httpVersions,omitempty" jsonschema:"auto 1.1 2 3; default auto"`
	TLSProfiles  []string          `json:"tlsProfiles,omitempty" jsonschema:"TLS fingerprints to try per client: go chrome firefox safari ios edge (default go). [go, chrome] with the chrome-full UA shows whether Bot Management keys on the UA or the TLS fingerprint. Browser profiles need an active customer that owns the host"`
	Headers      map[string]string `json:"headers,omitempty"`
	ResolveIP    string            `json:"resolveIp,omitempty"`
	Insecure     bool              `json:"insecure,omitempty"`
}

type compareArgs struct {
	URL            string            `json:"url"`
	OriginIP       string            `json:"originIp" jsonschema:"origin server IP to compare against the normal (edge) path"`
	Method         string            `json:"method,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	UserAgent      string            `json:"userAgent,omitempty"`
	HTTPVersion    string            `json:"httpVersion,omitempty"`
	TLSProfile     string            `json:"tlsProfile,omitempty" jsonschema:"TLS fingerprint for both sides: go (default) chrome firefox safari ios edge (active customer's zones only)"`
	OriginInsecure *bool             `json:"originInsecure,omitempty" jsonschema:"skip cert verification on the origin side (default true: origins often use Origin CA certs)"`
}

type historyListArgs struct {
	Limit int    `json:"limit,omitempty" jsonschema:"default 20"`
	Kind  string `json:"kind,omitempty" jsonschema:"request tls dns matrix compare trace suite"`
	Query string `json:"query,omitempty" jsonschema:"substring match on title/summary/tags/notes"`
}

type idArgs struct {
	ID string `json:"id"`
}

type getHistoryArgs struct {
	ID        string `json:"id"`
	BodyChars int    `json:"bodyChars,omitempty"`
}

type annotateArgs struct {
	ID   string `json:"id"`
	Note string `json:"note" jsonschema:"finding or review text shown in the app next to the run"`
}

type saveSuiteArgs struct {
	Suite suite.Suite `json:"suite"`
}

type addTestArgs struct {
	SuiteID   string     `json:"suiteId,omitempty" jsonschema:"existing suite id; created if missing"`
	SuiteName string     `json:"suiteName,omitempty" jsonschema:"name used when creating a new suite"`
	Test      suite.Test `json:"test"`
}

type empty struct{}

func ptr[T any](v T) *T { return &v }

func runMCP(ctx context.Context) error {
	svc, err := service.New("mcp")
	if err != nil {
		return err
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "rayscope", Title: "Rayscope", Version: service.Version},
		&mcp.ServerOptions{Instructions: mcpInstructions})

	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(true)}
	local := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(false)}

	mcp.AddTool(s, &mcp.Tool{Name: "http_request", Annotations: ro,
		Description: "Send an HTTP(S) request and return status, all response headers, detected CDN/stack, Cloudflare Ray ID + colo, cache status, block/challenge detection (WAF, 1xxx/52x codes, edge vs origin), TLS summary, timings (DNS/connect/TLS/TTFB) and a clipped body. Supports --resolve style IP pinning and SNI override."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in httpArgs) (*mcp.CallToolResult, any, error) {
			run := svc.Request(ctx, in.spec())
			return nil, view.RequestOf(run.HistoryID, run.Result, view.Options{BodyChars: in.BodyChars, RequestHeaders: true}), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "run_curl", Annotations: ro,
		Description: "Parse a curl command (as copied from browser devtools or a runbook) and execute it with full inspection. Returns the same shape as http_request plus parser warnings."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in curlArgs) (*mcp.CallToolResult, any, error) {
			run, warns, err := svc.RunCurl(ctx, in.Command)
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"warnings": warns, "result": view.RequestOf(run.HistoryID, run.Result, view.Options{BodyChars: in.BodyChars, RequestHeaders: true})}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "tls_inspect", Annotations: ro,
		Description: "TLS handshake inspection: negotiated version/cipher/key exchange (incl. post-quantum X25519MLKEM768), ALPN, OCSP stapling, full certificate chain with SANs/expiry/issuer, trust verification, Cloudflare Origin CA detection. Optional scans of TLS 1.0-1.3 support, key-exchange groups and TLS 1.2 cipher suites."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in probe.TLSSpec) (*mcp.CallToolResult, any, error) {
			run := svc.TLS(ctx, in)
			r := *run.Result
			if r.Negotiated != nil {
				n := *r.Negotiated
				chain := make([]probe.CertInfo, len(n.Chain))
				for i, c := range n.Chain {
					c.PEM = ""
					if len(c.SANs) > 30 {
						c.SANs = c.SANs[:30]
					}
					chain[i] = c
				}
				n.Chain = chain
				r.Negotiated = &n
			}
			return nil, map[string]any{"historyId": run.HistoryID, "flags": view.FlagTexts(r.Flags), "result": r}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "dns_lookup", Annotations: ro,
		Description: "Resolve a name via the system resolver and DNS-over-HTTPS (Cloudflare 1.1.1.1, Google). Flags Cloudflare-proxied IPs (orange cloud), nameserver/CNAME provider, ECH in HTTPS records and resolver disagreement. With checks=true also runs Cloudflare support checks, returned as checks[] {id, level, title, detail, fix, evidence}: delegation (registrar NS vs the zone's NS vs the Cloudflare-assigned pair — taken from the active customer's pull — so 'zone stays Pending/Moved'), lame nameservers, DNSSEC (DS at the parent vs DNSKEY: stale DS after a move, DS missing at the registrar; 1.1.1.1 AD / SERVFAIL with Extended DNS Errors), CAA climb vs Cloudflare's CAs (letsencrypt.org, pki.goog, ssl.com; issuewild for the Universal SSL wildcard) and partial (CNAME to *.cdn.cloudflare.net) setup."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in probe.DNSSpec) (*mcp.CallToolResult, any, error) {
			run := svc.DNS(ctx, in)
			return nil, map[string]any{"historyId": run.HistoryID, "flags": view.FlagTexts(run.Result.Flags), "summary": run.Result.Summary, "answers": run.Result.Answers, "error": run.Result.Error,
				"zone": run.Result.Zone, "checks": run.Result.Checks}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "waf_matrix", Annotations: ro,
		Description: "403/WAF check matrix: send the same request as many client profiles (curl, browsers, bots, empty UA) × methods × HTTP versions and tabulate status, block kind/code, cf-mitigated, Ray ID, colo, cache and page title per variant."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in matrixArgs) (*mcp.CallToolResult, any, error) {
			run := svc.Matrix(ctx, probe.MatrixSpec{
				Base:       probe.RequestSpec{URL: in.URL, Headers: headersFrom(in.Headers, ""), ResolveIP: in.ResolveIP, Insecure: in.Insecure},
				UserAgents: in.UserAgents, Methods: in.Methods, HTTPVersions: in.HTTPVersions, TLSProfiles: in.TLSProfiles})
			return nil, view.MatrixOf(run.HistoryID, run.Result), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "compare_edge_origin", Annotations: ro,
		Description: "Send the same request via normal DNS (edge/CDN) and pinned directly to an origin IP, then diff status, headers, body, certificate and CDN detection. Use to tell whether a behaviour (403, redirect, header) comes from the edge or the origin."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in compareArgs) (*mcp.CallToolResult, any, error) {
			oi := true
			if in.OriginInsecure != nil {
				oi = *in.OriginInsecure
			}
			base := probe.RequestSpec{URL: in.URL, Method: in.Method, Headers: headersFrom(in.Headers, in.UserAgent), HTTPVersion: in.HTTPVersion, TLSProfile: in.TLSProfile}
			run := svc.Compare(ctx, probe.EdgeVsOrigin(base, in.OriginIP, oi))
			return nil, view.CompareOf(run.HistoryID, run.Result), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "cf_trace", Annotations: ro,
		Description: "Fetch https://<host>/cdn-cgi/trace from a Cloudflare-proxied host: colo, client IP as seen by Cloudflare, loc, http version, tls version, sni, warp/gateway status, kex."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in probe.TraceSpec) (*mcp.CallToolResult, any, error) {
			run := svc.Trace(ctx, in)
			return nil, map[string]any{"historyId": run.HistoryID, "result": run.Result}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "list_history", Annotations: local,
		Description: "List recent runs (from the desktop app, CLI and MCP), newest first: id, kind, title, one-line summary, status, source, notes."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in historyListArgs) (*mcp.CallToolResult, any, error) {
			if in.Limit <= 0 {
				in.Limit = 20
			}
			es, err := svc.Store.List(store.ListOptions{Limit: in.Limit, Kind: in.Kind, Query: in.Query})
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"entries": es}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "get_history", Annotations: local,
		Description: "Get one run's full details by history id (bodies clipped)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in getHistoryArgs) (*mcp.CallToolResult, any, error) {
			e, err := svc.Store.Get(in.ID)
			if err != nil {
				return nil, nil, err
			}
			return nil, historyView(e, in.BodyChars), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "annotate_history", Annotations: &mcp.ToolAnnotations{IdempotentHint: false, DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
		Description: "Attach a review note / finding to a history entry. Notes show in the desktop app beside the run."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in annotateArgs) (*mcp.CallToolResult, any, error) {
			e, err := svc.Store.Annotate(in.ID, "claude", in.Note)
			if err != nil {
				return nil, nil, err
			}
			return nil, e, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "list_suites", Annotations: local,
		Description: "List saved test suites (shared with the desktop app)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			l, err := svc.Store.ListSuites()
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"suites": l}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "get_suite", Annotations: local,
		Description: "Get a test suite definition (requests + expectations)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in idArgs) (*mcp.CallToolResult, any, error) {
			su, err := svc.Store.GetSuite(in.ID)
			if err != nil {
				return nil, nil, err
			}
			return nil, su, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "save_suite", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true), OpenWorldHint: ptr(false)},
		Description: `Create or replace a test suite. Each test = request (url, method, headers[{name,value}], resolveIp, followRedirects...) + expect (status[], statusNot[], headers[{name, equals|contains|matches|absent}], bodyContains[], bodyNotContains[], bodyMatches, cdn, cacheStatus, blocked, blockKind, proto, finalUrl, location, maxTotalMs, maxTtfbMs, tlsMinVersion, certMinDays, remoteCloudflare). defaults.baseUrl lets test URLs start with "/". Replaces any suite with the same id.`},
		func(ctx context.Context, _ *mcp.CallToolRequest, in saveSuiteArgs) (*mcp.CallToolResult, any, error) {
			su, err := svc.Store.SaveSuite(in.Suite, "claude")
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"id": su.ID, "tests": len(su.Tests)}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "add_test", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
		Description: "Append one test to a suite (creating the suite if it does not exist)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in addTestArgs) (*mcp.CallToolResult, any, error) {
			var su *suite.Suite
			if in.SuiteID != "" {
				su, _ = svc.Store.GetSuite(in.SuiteID)
			}
			if su == nil {
				name := firstNonEmpty(in.SuiteName, in.SuiteID)
				if name == "" {
					return nil, nil, fmt.Errorf("suiteId or suiteName is required")
				}
				su = &suite.Suite{ID: in.SuiteID, Name: name}
			}
			su.Tests = append(su.Tests, in.Test)
			saved, err := svc.Store.SaveSuite(*su, "claude")
			if err != nil {
				return nil, nil, err
			}
			return nil, map[string]any{"id": saved.ID, "tests": len(saved.Tests)}, nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "run_suite", Annotations: ro,
		Description: "Run a saved suite and return pass/fail per test with each assertion's actual value."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in idArgs) (*mcp.CallToolResult, any, error) {
			run, err := svc.RunSuite(ctx, in.ID)
			if err != nil {
				return nil, nil, err
			}
			return nil, view.SuiteRunOf(run.HistoryID, run.Result), nil
		})

	mcp.AddTool(s, &mcp.Tool{Name: "ua_presets", Annotations: local,
		Description: "List the built-in client/User-Agent presets and the TLS profiles (tlsProfile / tlsProfiles)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			return nil, map[string]any{"presets": probe.UAPresets, "tlsProfiles": probe.TLSProfiles}, nil
		})

	addCustomerTools(s, svc)
	addCacheTools(s, svc)
	addDiagnoseTools(s, svc)
	addIncidentTools(s, svc)
	addCFConfigTools(s, svc)
	addHARReportTools(s, svc)
	addDNSTools(s, svc)

	fmt.Fprintln(os.Stderr, "rayscope MCP server ready (stdio), data:", svc.Store.Dir)
	return s.Run(ctx, &mcp.StdioTransport{})
}

func historyView(e *store.Entry, bodyChars int) any {
	o := view.Options{BodyChars: bodyChars, RequestHeaders: true}
	meta := e.Meta()
	var data any
	switch e.Kind {
	case "har":
		data = harHistoryView(e.Data) // mcp_har.go
	case "request":
		var r probe.RequestResult
		if json.Unmarshal(e.Data, &r) == nil {
			data = view.RequestOf("", &r, o)
		}
	case "compare":
		var r probe.CompareResult
		if json.Unmarshal(e.Data, &r) == nil {
			data = view.CompareOf("", &r)
		}
	case "matrix":
		var r probe.MatrixResult
		if json.Unmarshal(e.Data, &r) == nil {
			data = view.MatrixOf("", &r)
		}
	case "suite":
		var r suite.Run
		if json.Unmarshal(e.Data, &r) == nil {
			data = view.SuiteRunOf("", &r)
		}
	case "tls":
		var r probe.TLSResult
		if json.Unmarshal(e.Data, &r) == nil {
			if r.Negotiated != nil {
				for i := range r.Negotiated.Chain {
					r.Negotiated.Chain[i].PEM = ""
				}
			}
			data = r
		}
	}
	if data == nil {
		data = e.Data
	}
	return map[string]any{"entry": meta, "data": data}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
