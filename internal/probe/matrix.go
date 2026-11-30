package probe

import (
	"context"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// UAPreset is a named client profile used by the WAF matrix.
type UAPreset struct {
	Key       string   `json:"key"`
	Label     string   `json:"label"`
	UserAgent string   `json:"userAgent"`
	Headers   []Header `json:"headers,omitempty"`
}

var chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

// UAPresets lists built-in client profiles. Note: only headers change — the
// TLS (JA3/JA4) and HTTP/2 fingerprints remain Go's, which Bot Management can see.
var UAPresets = []UAPreset{
	{Key: "curl", Label: "curl", UserAgent: DefaultUserAgent},
	{Key: "chrome", Label: "Chrome (UA only)", UserAgent: chromeUA},
	{Key: "chrome-full", Label: "Chrome + browser headers", UserAgent: chromeUA, Headers: []Header{
		{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"},
		{"Accept-Language", "en-GB,en;q=0.9"},
		{"Accept-Encoding", "gzip, deflate, br, zstd"},
		{"Sec-Ch-Ua", `"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"`},
		{"Sec-Ch-Ua-Mobile", "?0"},
		{"Sec-Ch-Ua-Platform", `"Windows"`},
		{"Sec-Fetch-Dest", "document"},
		{"Sec-Fetch-Mode", "navigate"},
		{"Sec-Fetch-Site", "none"},
		{"Sec-Fetch-User", "?1"},
		{"Upgrade-Insecure-Requests", "1"},
	}},
	{Key: "firefox", Label: "Firefox", UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0"},
	{Key: "safari", Label: "Safari macOS", UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"},
	{Key: "iphone", Label: "iPhone Safari", UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"},
	{Key: "googlebot", Label: "Googlebot", UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
	{Key: "bingbot", Label: "Bingbot", UserAgent: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"},
	{Key: "claudebot", Label: "ClaudeBot", UserAgent: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"},
	{Key: "gptbot", Label: "GPTBot", UserAgent: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"},
	{Key: "python", Label: "python-requests", UserAgent: "python-requests/2.32.3"},
	{Key: "go", Label: "Go http client", UserAgent: "Go-http-client/2.0"},
	{Key: "wget", Label: "Wget", UserAgent: "Wget/1.24.5"},
	{Key: "empty", Label: "No User-Agent", UserAgent: ""},
}

// FindUAPreset resolves a preset key; unknown keys are treated as a raw UA.
func FindUAPreset(key string) UAPreset {
	for _, p := range UAPresets {
		if strings.EqualFold(p.Key, key) {
			return p
		}
	}
	return UAPreset{Key: "custom", Label: "Custom: " + key, UserAgent: key}
}

// MatrixSpec fans a base request out across client variants.
type MatrixSpec struct {
	Base         RequestSpec `json:"base"`
	UserAgents   []string    `json:"userAgents,omitempty" jsonschema:"UA preset keys (curl chrome chrome-full firefox safari iphone googlebot bingbot claudebot gptbot python go wget empty) or raw UA strings"`
	Methods      []string    `json:"methods,omitempty" jsonschema:"HTTP methods, default GET"`
	HTTPVersions []string    `json:"httpVersions,omitempty" jsonschema:"auto 1.1 2 3; default auto"`
	TLSProfiles  []string    `json:"tlsProfiles,omitempty" jsonschema:"client TLS fingerprints: go chrome firefox safari ios edge; default the base request's (go). Browser profiles only work against the active customer's zones"`
	Concurrency  int         `json:"concurrency,omitempty"`
}

// MatrixRow is one variant's outcome.
type MatrixRow struct {
	Label       string     `json:"label"`
	UAKey       string     `json:"uaKey"`
	UserAgent   string     `json:"userAgent"`
	Method      string     `json:"method"`
	HTTPVersion string     `json:"httpVersion"`
	TLSProfile  string     `json:"tlsProfile,omitempty"`
	JA4         string     `json:"ja4,omitempty"`
	Status      int        `json:"status"`
	Proto       string     `json:"proto,omitempty"`
	CDN         string     `json:"cdn,omitempty"`
	Server      string     `json:"server,omitempty"`
	RayID       string     `json:"rayId,omitempty"`
	Colo        string     `json:"colo,omitempty"`
	CacheStatus string     `json:"cacheStatus,omitempty"`
	Mitigated   string     `json:"mitigated,omitempty"`
	Block       *BlockInfo `json:"block,omitempty"`
	Title       string     `json:"title,omitempty"`
	Location    string     `json:"location,omitempty"`
	BodyBytes   int64      `json:"bodyBytes"`
	TotalMs     float64    `json:"totalMs"`
	Error       string     `json:"error,omitempty"`
	Headers     []Header   `json:"headers,omitempty"`
}

// MatrixResult is the outcome of a MatrixSpec.
type MatrixResult struct {
	Spec      MatrixSpec     `json:"spec"`
	StartedAt time.Time      `json:"startedAt"`
	Rows      []MatrixRow    `json:"rows"`
	ByStatus  map[string]int `json:"byStatus"`
	Flags     []Flag         `json:"flags,omitempty"`
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func htmlTitle(body string) string {
	if m := reTitle.FindStringSubmatch(body); m != nil {
		t := strings.Join(strings.Fields(html.UnescapeString(m[1])), " ")
		if len(t) > 120 {
			t = t[:120] + "…"
		}
		return t
	}
	return ""
}

// RunMatrix executes every UA × method × version combination.
func RunMatrix(ctx context.Context, spec MatrixSpec) *MatrixResult {
	if len(spec.UserAgents) == 0 {
		spec.UserAgents = []string{"curl", "chrome", "chrome-full", "googlebot", "python", "empty"}
	}
	if len(spec.Methods) == 0 {
		spec.Methods = []string{"GET"}
	}
	if len(spec.HTTPVersions) == 0 {
		spec.HTTPVersions = []string{"auto"}
	}
	if spec.Concurrency <= 0 {
		spec.Concurrency = 4
	}
	if len(spec.TLSProfiles) == 0 {
		spec.TLSProfiles = []string{TLSProfileKey(spec.Base.TLSProfile)}
	}
	type variant struct {
		ua      UAPreset
		method  string
		version string
		tls     string
	}
	var vs []variant
	for _, u := range spec.UserAgents {
		for _, tp := range spec.TLSProfiles {
			for _, m := range spec.Methods {
				for _, v := range spec.HTTPVersions {
					vs = append(vs, variant{FindUAPreset(u), strings.ToUpper(m), v, NormalizeTLSProfile(tp)})
				}
			}
		}
	}
	tlsLabels := len(spec.TLSProfiles) > 1 || IsBrowserTLSProfile(spec.TLSProfiles[0])
	res := &MatrixResult{Spec: spec, StartedAt: time.Now(), Rows: make([]MatrixRow, len(vs)), ByStatus: map[string]int{}}
	sem := make(chan struct{}, spec.Concurrency)
	var wg sync.WaitGroup
	for i, v := range vs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s := spec.Base
			s.Method = v.method
			s.HTTPVersion = v.version
			s.TLSProfile = v.tls
			var hs []Header
			for _, h := range s.Headers {
				if strings.EqualFold(h.Name, "user-agent") {
					continue
				}
				overridden := false
				for _, ph := range v.ua.Headers {
					if strings.EqualFold(ph.Name, h.Name) {
						overridden = true
					}
				}
				if !overridden {
					hs = append(hs, h)
				}
			}
			hs = append(hs, Header{Name: "User-Agent", Value: v.ua.UserAgent})
			hs = append(hs, v.ua.Headers...)
			s.Headers = hs
			r := Do(ctx, s)
			row := MatrixRow{Label: v.ua.Label, UAKey: v.ua.Key, UserAgent: v.ua.UserAgent, Method: v.method, HTTPVersion: Normalize(s).HTTPVersion, TLSProfile: TLSProfileKey(v.tls), Error: r.Error}
			if tlsLabels {
				row.Label += " · TLS " + row.TLSProfile
			}
			if hop := r.Final(); hop != nil {
				if hop.TLS != nil && hop.TLS.Client != nil {
					row.JA4 = hop.TLS.Client.JA4
				}
				row.Status, row.Proto = hop.Status, hop.Proto
				row.CDN, row.Server, row.RayID = hop.Detect.CDN, hop.Detect.Server, hop.Detect.RayID
				row.Colo, row.CacheStatus = hop.Detect.Colo, hop.Detect.CacheStatus
				row.Mitigated = hdrs(hop.Headers).get("cf-mitigated")
				row.Block = hop.Detect.Block
				row.Title = htmlTitle(hop.Body)
				row.Location = hop.Location
				row.BodyBytes = hop.BodyBytes
				row.TotalMs = hop.Timing.TotalMs
				row.Headers = hop.Headers
				if hop.Error != "" {
					row.Error = hop.Error
				}
			}
			res.Rows[i] = row
		}()
	}
	wg.Wait()
	statuses := map[int]bool{}
	for _, r := range res.Rows {
		k := fmt.Sprint(r.Status)
		if r.Status == 0 {
			k = "error"
		}
		res.ByStatus[k]++
		statuses[r.Status] = true
	}
	if len(statuses) > 1 {
		var list []string
		for s := range statuses {
			list = append(list, fmt.Sprint(s))
		}
		sort.Strings(list)
		res.Flags = append(res.Flags, Flag{"warn", "Responses differ by client: statuses " + strings.Join(list, ", ")})
	}
	res.Flags = append(res.Flags, tlsProfileFlags(res.Rows)...)
	blocked := 0
	for _, r := range res.Rows {
		if r.Block != nil && r.Block.Blocked {
			blocked++
		}
	}
	if blocked > 0 {
		res.Flags = append(res.Flags, Flag{"bad", fmt.Sprintf("%d of %d variants blocked/challenged", blocked, len(res.Rows))})
	} else {
		res.Flags = append(res.Flags, Flag{"ok", "No variant blocked"})
	}
	return res
}
