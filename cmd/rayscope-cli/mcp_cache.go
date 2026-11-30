package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/view"
)

type cacheArgs struct {
	URL           string            `json:"url" jsonschema:"URL to test with GET (scheme optional, defaults to https)"`
	Tries         int               `json:"tries,omitempty" jsonschema:"times to send the request, default 3, max 10"`
	DelayMs       int               `json:"delayMs,omitempty" jsonschema:"pause between tries in ms, default 500, max 5000"`
	ResolveIP     string            `json:"resolveIp,omitempty" jsonschema:"connect to this IP (pin an edge IP) like curl --resolve"`
	Headers       map[string]string `json:"headers,omitempty" jsonschema:"extra request headers sent on every try, e.g. Cookie or Authorization"`
	UserAgent     string            `json:"userAgent,omitempty" jsonschema:"UA preset key or raw User-Agent"`
	Bust          bool              `json:"bust,omitempty" jsonschema:"also send the URL twice with a random query parameter: shows whether the query string is part of the cache key"`
	SkipEncodings bool              `json:"skipEncodings,omitempty" jsonschema:"skip the Accept-Encoding comparison (gzip / br / identity)"`
	Insecure      bool              `json:"insecure,omitempty"`
}

func addCacheTools(s *mcp.Server, svc *service.Service) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(true)}
	mcp.AddTool(s, &mcp.Tool{Name: "cache_check", Annotations: ro,
		Description: "Why is (or isn't) this URL cached? Sends a GET several times and explains the cache behaviour, citing the header that drove each conclusion: " +
			"progression (MISS→HIT, always DYNAMIC/MISS/BYPASS), what each cf-cache-status means, DYNAMIC because the extension isn't in Cloudflare's default cacheable list, " +
			"BYPASS causes (Set-Cookie from the origin — Cloudflare's own __cf_bm etc. don't count, private/no-store/no-cache/max-age=0, Authorization, Vary: *), " +
			"effective edge TTL by precedence (Cloudflare-CDN-Cache-Control > CDN-Cache-Control > s-maxage > max-age > Expires > Cloudflare's per-status default; an Edge Cache TTL rule overrides all and is invisible), " +
			"Vary handling, query string in the cache key (bust=true) and Accept-Encoding variants. Works for other CDNs with generic directives. Read findings first."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cacheArgs) (*mcp.CallToolResult, any, error) {
			run := svc.Cache(ctx, probe.CacheSpec{URL: in.URL, Tries: in.Tries, DelayMs: in.DelayMs, ResolveIP: in.ResolveIP,
				Headers: headersFrom(in.Headers, in.UserAgent), Bust: in.Bust, SkipEncodings: in.SkipEncodings, Insecure: in.Insecure})
			return nil, view.CacheOf(run.HistoryID, run.Result), nil
		})
}
