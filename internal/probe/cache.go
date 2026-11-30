package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CacheSpec describes a cache check: the same GET sent several times, with
// optional cache-key and Accept-Encoding experiments.
type CacheSpec struct {
	URL           string   `json:"url" jsonschema:"absolute URL to test with GET (scheme optional, defaults to https)"`
	Tries         int      `json:"tries,omitempty" jsonschema:"times to send the request, default 3, max 10"`
	DelayMs       int      `json:"delayMs,omitempty" jsonschema:"pause between tries in ms, default 500, max 5000"`
	ResolveIP     string   `json:"resolveIp,omitempty" jsonschema:"connect to this IP for the URL host (curl --resolve), e.g. a specific edge IP"`
	Headers       []Header `json:"headers,omitempty" jsonschema:"extra request headers sent on every try (e.g. Cookie, Authorization)"`
	Bust          bool     `json:"bust,omitempty" jsonschema:"also request the URL twice with a random query parameter, to show the query string is part of the cache key"`
	SkipEncodings bool     `json:"skipEncodings,omitempty" jsonschema:"skip the Accept-Encoding comparison (gzip, br, identity)"`
	HTTPVersion   string   `json:"httpVersion,omitempty" jsonschema:"auto, 1.1 or 2"`
	Insecure      bool     `json:"insecure,omitempty" jsonschema:"skip TLS certificate verification"`
	TimeoutMs     int      `json:"timeoutMs,omitempty"`
}

// CacheTry is one request's cache-relevant response headers.
type CacheTry struct {
	Label             string   `json:"label"` // "1", "bust 1", "gzip"…
	URL               string   `json:"url"`
	AcceptEncoding    string   `json:"acceptEncoding,omitempty"`
	Status            int      `json:"status"`
	CacheStatus       string   `json:"cacheStatus,omitempty"` // raw value
	CacheHeader       string   `json:"cacheHeader,omitempty"` // header it came from
	Norm              string   `json:"norm,omitempty"`        // HIT, MISS, DYNAMIC… ("" = none)
	Age               string   `json:"age,omitempty"`
	CacheControl      string   `json:"cacheControl,omitempty"`
	CDNCacheControl   string   `json:"cdnCacheControl,omitempty"`
	CFCDNCacheControl string   `json:"cfCdnCacheControl,omitempty"`
	Vary              string   `json:"vary,omitempty"`
	SetCookies        []string `json:"setCookies,omitempty"` // names only
	ETag              string   `json:"etag,omitempty"`
	LastModified      string   `json:"lastModified,omitempty"`
	Expires           string   `json:"expires,omitempty"`
	Date              string   `json:"date,omitempty"`
	ContentType       string   `json:"contentType,omitempty"`
	ContentLength     string   `json:"contentLength,omitempty"`
	ContentEncoding   string   `json:"contentEncoding,omitempty"`
	WireBytes         int64    `json:"wireBytes"`
	CDN               string   `json:"cdn,omitempty"`
	RayID             string   `json:"rayId,omitempty"`
	Colo              string   `json:"colo,omitempty"`
	TotalMs           float64  `json:"totalMs"`
	TTFBMs            float64  `json:"ttfbMs"`
	Blocked           string   `json:"blocked,omitempty"` // detected block/challenge, e.g. "Cloudflare: Challenge page"
	Error             string   `json:"error,omitempty"`
}

// CacheFinding is one conclusion, with the header/value that drove it.
type CacheFinding struct {
	Area     string `json:"area"`  // status | eligibility | bypass | ttl | vary | key | encoding | directives
	Level    string `json:"level"` // ok | info | warn | bad
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Evidence string `json:"evidence,omitempty"` // e.g. "cf-cache-status: DYNAMIC"
}

// EdgeTTL is the effective shared-cache freshness lifetime as far as the
// response headers show it.
type EdgeTTL struct {
	Seconds   *int64   `json:"seconds,omitempty"`
	Remaining *int64   `json:"remainingSeconds,omitempty"` // seconds minus Age
	Source    string   `json:"source"`                     // header: value that set it
	Notes     []string `json:"notes,omitempty"`
}

// CacheResult is the outcome of a cache check.
type CacheResult struct {
	Spec        CacheSpec      `json:"spec"`
	StartedAt   time.Time      `json:"startedAt"`
	URL         string         `json:"url"`
	CDN         string         `json:"cdn,omitempty"`
	Cloudflare  bool           `json:"cloudflare"`
	Tries       []CacheTry     `json:"tries"`
	Bust        []CacheTry     `json:"bust,omitempty"`
	Encodings   []CacheTry     `json:"encodings,omitempty"`
	Progression string         `json:"progression"` // "MISS → HIT → HIT"
	Pattern     string         `json:"pattern"`     // warmed | hit | always-miss | dynamic | bypass | revalidating | mixed | uncached | none | error
	Colos       []string       `json:"colos,omitempty"`
	TTL         *EdgeTTL       `json:"ttl,omitempty"`
	Findings    []CacheFinding `json:"findings"`
	Flags       []Flag         `json:"flags,omitempty"`
	Error       string         `json:"error,omitempty"`
}

// CFDefaultCacheExtensions is Cloudflare's default cacheable file-extension
// list (developers.cloudflare.com/cache/concepts/default-cache-behavior/).
// Cloudflare caches by extension, not MIME type; robots.txt is also cached.
var CFDefaultCacheExtensions = []string{
	"7z", "avi", "avif", "apk", "bin", "bmp", "bz2", "class", "css", "csv", "doc", "docx", "dmg", "ejs", "eot", "eps",
	"exe", "flac", "gif", "gz", "ico", "iso", "jar", "jpg", "jpeg", "js", "mid", "midi", "mkv", "mp3", "mp4", "ogg",
	"otf", "pdf", "pict", "pls", "png", "ppt", "pptx", "ps", "rar", "svg", "svgz", "swf", "tar", "tif", "tiff", "ttf",
	"webm", "webp", "woff", "woff2", "xls", "xlsx", "zip", "zst",
}

// cfDefaultTTL is Cloudflare's edge TTL by status when the origin sends no
// freshness information; other statuses aren't cached by default.
var cfDefaultTTL = map[int]int64{200: 7200, 206: 7200, 301: 7200, 302: 1200, 303: 1200, 404: 180, 410: 180}

// cfStatusMeaning paraphrases Cloudflare's CF-Cache-Status definitions
// (developers.cloudflare.com/cache/concepts/cache-responses/).
var cfStatusMeaning = map[string]string{
	"HIT":         "Found in Cloudflare's cache and served from it.",
	"MISS":        "Eligible for cache but not in this data centre's cache at request time, so it was fetched from the origin (and stored if the response is cacheable).",
	"EXPIRED":     "Found in cache but past its edge TTL, so it was fetched from the origin again.",
	"STALE":       "Served from cache although expired, because Cloudflare couldn't reach the origin to refresh it.",
	"BYPASS":      "Eligible for cache at request time, but the origin's response turned out not to be cacheable.",
	"REVALIDATED": "An expired copy that the origin confirmed unchanged with a conditional request (If-None-Match / If-Modified-Since); served from cache after waiting for the origin.",
	"UPDATING":    "An expired copy served from cache while Cloudflare refreshes it from the origin in the background.",
	"DYNAMIC":     "Not eligible for cache at request time, so Cloudflare went straight to the origin without a cache lookup.",
	"NONE":        "Cloudflare generated the response itself (e.g. a redirect rule, Worker or error page); not eligible for caching.",
	"UNKNOWN":     "Cloudflare generated the response itself (e.g. a redirect rule, Worker or error page); not eligible for caching.",
}

const (
	maxCacheTries   = 10
	defaultTries    = 3
	defaultDelayMs  = 500
	maxCacheDelayMs = 5000
)

// CacheCheck runs the cache check and explains the result.
func CacheCheck(ctx context.Context, spec CacheSpec) *CacheResult {
	return cacheCheck(ctx, Do, spec)
}

type doFunc func(context.Context, RequestSpec) *RequestResult

func cacheCheck(ctx context.Context, do doFunc, spec CacheSpec) *CacheResult {
	switch {
	case spec.Tries <= 0:
		spec.Tries = defaultTries
	case spec.Tries > maxCacheTries:
		spec.Tries = maxCacheTries
	}
	switch {
	case spec.DelayMs == 0:
		spec.DelayMs = defaultDelayMs
	case spec.DelayMs < 0:
		spec.DelayMs = 0
	case spec.DelayMs > maxCacheDelayMs:
		spec.DelayMs = maxCacheDelayMs
	}
	base := Normalize(RequestSpec{URL: spec.URL, Method: http.MethodGet, Headers: spec.Headers, ResolveIP: spec.ResolveIP,
		HTTPVersion: spec.HTTPVersion, Insecure: spec.Insecure, TimeoutMs: spec.TimeoutMs})
	res := &CacheResult{Spec: spec, StartedAt: time.Now(), URL: base.URL}
	u, err := url.Parse(base.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		res.Error = "invalid URL: " + spec.URL
		res.Pattern = "error"
		return res
	}

	pause := func() bool {
		if spec.DelayMs <= 0 {
			return ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Duration(spec.DelayMs) * time.Millisecond):
			return true
		}
	}
	send := func(label string, rs RequestSpec, ae string) CacheTry {
		if ae != "" {
			rs.Headers = withHeader(rs.Headers, "Accept-Encoding", ae)
		}
		return cacheTryFrom(label, ae, do(ctx, rs))
	}

	for i := 0; i < spec.Tries; i++ {
		if i > 0 && !pause() {
			break
		}
		res.Tries = append(res.Tries, send(strconv.Itoa(i+1), base, ""))
	}
	if spec.Bust && ctx.Err() == nil {
		bs := base
		bs.URL = bustURL(u)
		for i := 0; i < 2 && pause(); i++ {
			res.Bust = append(res.Bust, send(fmt.Sprintf("bust %d", i+1), bs, ""))
		}
	}
	if !spec.SkipEncodings && ctx.Err() == nil {
		for _, ae := range []string{"gzip", "br", "identity"} {
			if !pause() {
				break
			}
			res.Encodings = append(res.Encodings, send(ae, base, ae))
		}
	}
	explainCache(res, base.Headers, u)
	return res
}

// withHeader replaces (case-insensitively) or adds a header.
func withHeader(hs []Header, name, value string) []Header {
	out := make([]Header, 0, len(hs)+1)
	for _, h := range hs {
		if !strings.EqualFold(h.Name, name) {
			out = append(out, h)
		}
	}
	return append(out, Header{Name: name, Value: value})
}

// bustURL adds a random query parameter (wrcb=…) to the URL.
func bustURL(u *url.URL) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	c := *u
	q := "wrcb=" + hex.EncodeToString(b)
	if c.RawQuery == "" {
		c.RawQuery = q
	} else {
		c.RawQuery += "&" + q
	}
	return c.String()
}

// cacheStatusHeaders are checked in order for a cache result, as in Detect.
var cacheStatusHeaders = []string{"cf-cache-status", "x-cache", "akamai-cache-status", "x-vercel-cache", "cdn-cache", "x-cache-status", "x-proxy-cache"}

func cacheTryFrom(label, ae string, r *RequestResult) CacheTry {
	t := CacheTry{Label: label, AcceptEncoding: ae, URL: r.Spec.URL}
	hop := r.Final()
	if hop == nil {
		t.Error = firstNonEmpty(r.Error, "no response")
		return t
	}
	h := hdrs(hop.Headers)
	t.URL, t.Status, t.Error = hop.URL, hop.Status, hop.Error
	for _, n := range cacheStatusHeaders {
		if v := h.get(n); v != "" {
			t.CacheStatus, t.CacheHeader = v, n
			break
		}
	}
	t.Norm = normCacheStatus(t.CacheStatus)
	t.Age = h.get("age")
	t.CacheControl = strings.Join(h.all("cache-control"), ", ")
	t.CDNCacheControl = strings.Join(h.all("cdn-cache-control"), ", ")
	t.CFCDNCacheControl = strings.Join(h.all("cloudflare-cdn-cache-control"), ", ")
	t.Vary = strings.Join(h.all("vary"), ", ")
	t.SetCookies = setCookieNames(hop.Headers)
	t.ETag, t.LastModified, t.Expires, t.Date = h.get("etag"), h.get("last-modified"), h.get("expires"), h.get("date")
	t.ContentType, t.ContentLength, t.ContentEncoding = h.get("content-type"), h.get("content-length"), h.get("content-encoding")
	t.WireBytes = hop.WireBytes
	t.CDN, t.RayID, t.Colo = hop.Detect.CDN, hop.Detect.RayID, hop.Detect.Colo
	t.TotalMs, t.TTFBMs = hop.Timing.TotalMs, hop.Timing.FirstByteMs
	if b := hop.Detect.Block; b != nil && b.Blocked {
		t.Blocked = b.Vendor + ": " + b.Kind + strings.TrimSuffix(" "+b.Code, " ")
	}
	return t
}

// normCacheStatus maps vendor cache values to one word: Cloudflare's
// statuses as-is, others ("Hit from cloudfront", "TCP_MISS", Fastly's
// "MISS, HIT" — last layer wins) to HIT / MISS / … ; "" when unknown.
func normCacheStatus(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	if v == "" {
		return ""
	}
	if i := strings.LastIndexByte(v, ','); i >= 0 {
		v = strings.TrimSpace(v[i+1:])
	}
	for _, k := range []string{"REVALIDATED", "UPDATING", "EXPIRED", "STALE", "BYPASS", "DYNAMIC", "UNKNOWN", "NONE", "REFRESH", "MISS", "HIT", "PASS"} {
		if strings.Contains(v, k) {
			switch k {
			case "REFRESH":
				return "EXPIRED"
			case "PASS":
				return "BYPASS"
			}
			return k
		}
	}
	return v
}

// ccDirectives parses a Cache-Control style value into lower-case directive
// names and (unquoted) values.
func ccDirectives(v string) map[string]string {
	out := map[string]string{}
	for _, part := range splitOutsideQuotes(v, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, val, _ := strings.Cut(part, "=")
		n = strings.ToLower(strings.TrimSpace(n))
		if _, dup := out[n]; !dup {
			out[n] = strings.Trim(strings.TrimSpace(val), `"`)
		}
	}
	return out
}

func splitOutsideQuotes(s string, sep byte) []string {
	var out []string
	inQ, st := false, 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			inQ = !inQ
		case s[i] == sep && !inQ:
			out = append(out, s[st:i])
			st = i + 1
		}
	}
	return append(out, s[st:])
}

func secs(d map[string]string, k string) (int64, bool) {
	v, ok := d[k]
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// HumanSeconds renders a duration in seconds as "45s", "10m", "2h", "1d 2h".
func HumanSeconds(s int64) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		if s%60 == 0 {
			return fmt.Sprintf("%dm", s/60)
		}
		return fmt.Sprintf("%dm %ds", s/60, s%60)
	case s < 86400:
		if s%3600 == 0 {
			return fmt.Sprintf("%dh", s/3600)
		}
		return fmt.Sprintf("%dh %dm", s/3600, s%3600/60)
	}
	if s%86400 == 0 {
		return fmt.Sprintf("%dd", s/86400)
	}
	return fmt.Sprintf("%dd %dh", s/86400, s%86400/3600)
}

// governing returns the header Cloudflare (or a generic shared cache) uses
// for caching decisions: Cloudflare-CDN-Cache-Control, else
// CDN-Cache-Control, else Cache-Control.
func governing(t CacheTry, cf bool) (name, value string) {
	if cf && t.CFCDNCacheControl != "" {
		return "Cloudflare-CDN-Cache-Control", t.CFCDNCacheControl
	}
	if t.CDNCacheControl != "" {
		return "CDN-Cache-Control", t.CDNCacheControl
	}
	return "Cache-Control", t.CacheControl
}

// edgeTTL works out the effective edge TTL by Cloudflare's precedence.
func edgeTTL(t CacheTry, cf bool) *EdgeTTL {
	e := &EdgeTTL{}
	set := func(n int64, src string) { e.Seconds, e.Source = &n, src }
	name, val := governing(t, cf)
	d := ccDirectives(val)
	switch {
	case val == "":
	case hasAny(d, "no-store", "private"):
		e.Source = name + ": " + val
		e.Notes = append(e.Notes, "Not stored by a shared cache ("+strings.Join(present(d, "no-store", "private"), ", ")+").")
		return e
	}
	if val != "" {
		if n, ok := secs(d, "s-maxage"); ok {
			set(n, name+": "+val)
			if m, ok := secs(d, "max-age"); ok && m != n {
				e.Notes = append(e.Notes, fmt.Sprintf("s-maxage overrides max-age (%s, which browsers use) for shared caches like Cloudflare.", HumanSeconds(m)))
			}
			if _, ok := d["stale-while-revalidate"]; ok && cf {
				e.Notes = append(e.Notes, "Cloudflare doesn't apply stale-while-revalidate when s-maxage is set.")
			}
		} else if n, ok := secs(d, "max-age"); ok {
			set(n, name+": "+val)
		}
	}
	if e.Seconds == nil && val == "" && t.Expires != "" {
		exp, err1 := http.ParseTime(t.Expires)
		date, err2 := http.ParseTime(t.Date)
		if err1 == nil {
			if err2 != nil {
				date = time.Now()
			}
			n := int64(exp.Sub(date).Seconds())
			if n < 0 {
				n = 0
			}
			set(n, "Expires: "+t.Expires)
		}
	}
	if e.Seconds == nil && cf {
		if n, ok := cfDefaultTTL[t.Status]; ok && !hasAny(d, "no-cache") {
			set(n, fmt.Sprintf("Cloudflare default for status %d (no max-age, s-maxage or Expires from the origin)", t.Status))
		} else if !ok {
			e.Source = fmt.Sprintf("status %d isn't cached by default (Cloudflare caches 200, 206, 301, 302, 303, 404 and 410)", t.Status)
		}
	}
	if e.Seconds == nil && e.Source == "" {
		if val != "" {
			e.Source = name + ": " + val
		} else {
			e.Source = "no freshness headers"
			if !cf {
				e.Notes = append(e.Notes, "Without max-age, s-maxage or Expires a cache may use a heuristic lifetime (often 10% of the time since Last-Modified).")
			}
		}
	}
	if e.Seconds != nil && *e.Seconds == 0 || hasAny(d, "no-cache") {
		e.Notes = append(e.Notes, "Zero lifetime / no-cache: every request must be revalidated with the origin. With Origin Cache Control (always on for Free, Pro and Business) Cloudflare may store it and revalidate each time (EXPIRED / REVALIDATED); with it off (an Enterprise option) it isn't cached (BYPASS).")
	}
	if age, err := strconv.ParseInt(strings.TrimSpace(t.Age), 10, 64); err == nil && e.Seconds != nil && *e.Seconds > 0 {
		r := *e.Seconds - age
		if r < 0 {
			r = 0
		}
		e.Remaining = &r
	}
	if cf {
		switch name {
		case "Cloudflare-CDN-Cache-Control", "CDN-Cache-Control":
			if t.CacheControl != "" {
				e.Notes = append(e.Notes, "Cloudflare uses "+name+" and ignores Cache-Control ("+t.CacheControl+") for its own cache; Cache-Control still reaches browsers.")
			}
			if t.Expires != "" {
				e.Notes = append(e.Notes, "Expires doesn't affect Cloudflare's caching when a CDN-Cache-Control header is used.")
			}
		}
		if t.CFCDNCacheControl == "" {
			e.Notes = append(e.Notes, "Cloudflare-CDN-Cache-Control is consumed by Cloudflare and not forwarded, so if the origin sends it you won't see it here — check the origin directly (Edge vs origin).")
		}
		e.Notes = append(e.Notes, "An Edge Cache TTL Cache Rule overrides all of these (including s-maxage) and isn't visible in response headers.")
	}
	return e
}

func hasAny(d map[string]string, keys ...string) bool { return len(present(d, keys...)) > 0 }

func present(d map[string]string, keys ...string) []string {
	var out []string
	for _, k := range keys {
		if _, ok := d[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// pathExt is the lower-case extension of the URL path's last segment.
func pathExt(u *url.URL) string {
	return strings.TrimPrefix(strings.ToLower(path.Ext(path.Base(u.Path))), ".")
}

func isDefaultCacheable(u *url.URL) (bool, string) {
	if strings.EqualFold(u.Path, "/robots.txt") {
		return true, "robots.txt"
	}
	ext := pathExt(u)
	for _, e := range CFDefaultCacheExtensions {
		if e == ext {
			return true, "." + ext
		}
	}
	if ext == "" {
		return false, "no file extension"
	}
	return false, "." + ext
}

func uniqueNorms(ts []CacheTry) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range ts {
		if t.Norm != "" && !seen[t.Norm] {
			seen[t.Norm] = true
			out = append(out, t.Norm)
		}
	}
	return out
}

func okTries(ts []CacheTry) []CacheTry {
	var out []CacheTry
	for _, t := range ts {
		if t.Status > 0 {
			out = append(out, t)
		}
	}
	return out
}

// explainCache fills progression, pattern, TTL, findings and flags.
func explainCache(res *CacheResult, reqHeaders []Header, u *url.URL) {
	tries := okTries(res.Tries)
	var prog []string
	for _, t := range res.Tries {
		switch {
		case t.Status == 0:
			prog = append(prog, "ERR")
		case t.Norm == "":
			prog = append(prog, "—")
		default:
			prog = append(prog, t.Norm)
		}
	}
	res.Progression = strings.Join(prog, " → ")
	if len(tries) == 0 {
		res.Pattern = "error"
		if res.Error == "" && len(res.Tries) > 0 {
			res.Error = res.Tries[0].Error
		}
		res.Flags = []Flag{{Level: "bad", Text: "No response"}}
		return
	}
	last := tries[len(tries)-1]
	res.CDN = last.CDN
	res.Cloudflare = last.CDN == "Cloudflare"
	cf := res.Cloudflare
	seenColo := map[string]bool{}
	for _, t := range tries {
		if t.Colo != "" && !seenColo[t.Colo] {
			seenColo[t.Colo] = true
			res.Colos = append(res.Colos, t.Colo)
		}
	}
	add := func(f CacheFinding) { res.Findings = append(res.Findings, f) }
	statusEv := func(t CacheTry) string {
		if t.CacheHeader == "" {
			return ""
		}
		return t.CacheHeader + ": " + t.CacheStatus
	}
	norms := make([]string, len(tries))
	for i, t := range tries {
		norms[i] = t.Norm
	}
	count := func(k string) int {
		n := 0
		for _, s := range norms {
			if s == k {
				n++
			}
		}
		return n
	}
	all := func(k string) bool { return count(k) == len(norms) }
	firstHit := -1
	for i, s := range norms {
		if s == "HIT" {
			firstHit = i
			break
		}
	}
	missBeforeHit := false
	for i := 0; i < firstHit; i++ {
		if norms[i] == "MISS" || norms[i] == "EXPIRED" {
			missBeforeHit = true
		}
	}
	hitThenMiss := false
	for i := firstHit + 1; firstHit >= 0 && i < len(norms); i++ {
		if norms[i] == "MISS" || norms[i] == "EXPIRED" {
			hitThenMiss = true
		}
	}

	if last.Blocked != "" {
		add(CacheFinding{Area: "status", Level: "warn", Title: "The response is a block or challenge (" + last.Blocked + ")",
			Detail:   "The edge answered with a security response rather than the content, so this shows little about caching. Retry with a browser User-Agent preset or the visitor's cookies.",
			Evidence: fmt.Sprintf("status %d", last.Status)})
	}

	// ---- progression ----
	cacheHdr := last.CacheHeader
	switch {
	case all(""):
		res.Pattern = "none"
		lvl := "info"
		if cf {
			lvl = "warn"
		}
		add(CacheFinding{Area: "status", Level: lvl, Title: "No cache status header",
			Detail: "The response carries none of cf-cache-status, x-cache, akamai-cache-status, x-vercel-cache. Without it the cache result can only be inferred from Age and the caching headers."})
	case all("DYNAMIC"):
		res.Pattern = "dynamic"
		add(CacheFinding{Area: "status", Level: "info", Title: "Always DYNAMIC — Cloudflare didn't consider it for caching", Detail: cfStatusMeaning["DYNAMIC"], Evidence: statusEv(last)})
	case count("BYPASS") > 0:
		res.Pattern = "bypass"
		add(CacheFinding{Area: "status", Level: "warn", Title: "BYPASS — eligible, but the response wasn't cacheable", Detail: cfStatusMeaning["BYPASS"] + " The causes below are what the response headers show.", Evidence: statusEv(last)})
	case firstHit >= 0 && missBeforeHit && !hitThenMiss:
		res.Pattern = "warmed"
		add(CacheFinding{Area: "status", Level: "ok", Title: "Cached: " + res.Progression,
			Detail: "The first request filled this data centre's cache and later ones were served from it.", Evidence: statusEv(last)})
	case all("HIT"):
		res.Pattern = "hit"
		add(CacheFinding{Area: "status", Level: "ok", Title: "Already cached — every try was a HIT", Detail: cfStatusMeaning["HIT"], Evidence: statusEv(last)})
	case all("MISS"):
		res.Pattern = "always-miss"
		d := "Every try went to the origin. Usual causes: the response isn't storable (see TTL and directives), each try reached a different data centre or cache server, the cache key changes per request (a Cache Rule keying on a cookie/header, or a random query string), or the object is evicted immediately (very large / rarely requested)."
		if len(res.Colos) > 1 {
			d += " The tries reached different colos (" + strings.Join(res.Colos, ", ") + "), and each colo has its own cache."
		}
		add(CacheFinding{Area: "status", Level: "warn", Title: "Always MISS", Detail: d, Evidence: statusEv(last)})
	case hitThenMiss:
		res.Pattern = "mixed"
		d := "A HIT was followed by a MISS: the tries probably reached different data centres or cache servers, or the object was evicted or purged in between."
		if len(res.Colos) > 1 {
			d += " Colos seen: " + strings.Join(res.Colos, ", ") + "."
		}
		add(CacheFinding{Area: "status", Level: "warn", Title: "Inconsistent: " + res.Progression, Detail: d, Evidence: statusEv(last)})
	case count("REVALIDATED")+count("EXPIRED")+count("UPDATING")+count("STALE") > 0:
		res.Pattern = "revalidating"
	case count("NONE")+count("UNKNOWN") > 0:
		res.Pattern = "uncached"
	default:
		res.Pattern = "mixed"
	}
	// Meaning of each special status that appeared.
	for _, s := range uniqueNorms(tries) {
		switch s {
		case "EXPIRED", "REVALIDATED", "UPDATING", "STALE", "NONE", "UNKNOWN":
			lvl := "info"
			if s == "STALE" {
				lvl = "warn"
			}
			detail := cfStatusMeaning[s]
			if !cf {
				detail = genericStatusMeaning(s)
			}
			if s == "REVALIDATED" {
				var ev []string
				if last.ETag != "" {
					ev = append(ev, "ETag "+last.ETag)
				}
				if last.LastModified != "" {
					ev = append(ev, "Last-Modified "+last.LastModified)
				}
				if len(ev) > 0 {
					detail += " Validators: " + strings.Join(ev, ", ") + "."
				}
			}
			if s == "STALE" && cf {
				detail += " Check the origin's health; stale-if-error or Always Online allowed this."
			}
			add(CacheFinding{Area: "status", Level: lvl, Title: s, Detail: detail, Evidence: cacheHdr + ": " + s})
		}
	}

	// ---- eligibility (Cloudflare: by file extension) ----
	if cf {
		def, ext := isDefaultCacheable(u)
		anyCached := count("HIT")+count("MISS")+count("EXPIRED")+count("REVALIDATED")+count("UPDATING")+count("STALE")+count("BYPASS") > 0
		switch {
		case res.Pattern == "dynamic" && !def:
			add(CacheFinding{Area: "eligibility", Level: "info", Title: "Not a default cacheable file type (" + ext + ")",
				Detail:   "Cloudflare caches by file extension, not Content-Type, and HTML / JSON / extensionless paths aren't in its default list. Without a Cache Rule setting 'Eligible for cache' (cache everything) or a Worker caching it, requests go straight to the origin — expected for pages and APIs.",
				Evidence: "path " + u.Path + " · content-type " + orDash(last.ContentType)})
		case res.Pattern == "dynamic" && def:
			add(CacheFinding{Area: "eligibility", Level: "warn", Title: ext + " is normally cached, but this was DYNAMIC",
				Detail:   "The extension is in Cloudflare's default cacheable list, so something made it ineligible at request time: a Cache Rule with 'Bypass cache', a Page Rule with Cache Level: Bypass, a Worker or Snippet fetching it with caching disabled, or a non-GET request.",
				Evidence: "path " + u.Path + " · " + statusEv(last)})
		case anyCached && !def:
			what := ext + " isn't a default cacheable type"
			if ext == "no file extension" {
				what = "extensionless paths aren't a default cacheable type"
			}
			add(CacheFinding{Area: "eligibility", Level: "info", Title: "Cached although " + what,
				Detail:   "A Cache Rule ('Eligible for cache' / cache everything), a Page Rule or a Worker is making this cacheable.",
				Evidence: "path " + u.Path + " · " + statusEv(last)})
		case def:
			add(CacheFinding{Area: "eligibility", Level: "ok", Title: ext + " is in Cloudflare's default cacheable list", Evidence: "path " + u.Path})
		}
	}

	// ---- bypass causes / directives ----
	name, val := governing(last, cf)
	d := ccDirectives(val)
	var originCookies, edgeCookies []string
	seenCk := map[string]bool{}
	for _, t := range tries {
		for _, c := range t.SetCookies {
			if seenCk[c] {
				continue
			}
			seenCk[c] = true
			if cf && IsEdgeCookie(c) {
				edgeCookies = append(edgeCookies, c)
			} else {
				originCookies = append(originCookies, c)
			}
		}
	}
	bypass := res.Pattern == "bypass"
	causes := 0
	if len(originCookies) > 0 {
		lvl, title := "info", "Response sets cookies"
		detail := "A shared cache must not hand one visitor's Set-Cookie to another."
		if cf {
			detail = "Cloudflare doesn't cache a response that carries Set-Cookie at the default cache level (with Origin Cache Control off it may cache it with Set-Cookie stripped)."
			if bypass || res.Pattern == "always-miss" {
				lvl, title = "bad", "Set-Cookie on the response prevents caching"
				causes++
			} else if res.Pattern == "warmed" || res.Pattern == "hit" {
				detail += " It is cached anyway here, so a Cache Rule or Worker is overriding that, or the cookie is added after the cache (e.g. by a Transform Rule)."
			}
		}
		add(CacheFinding{Area: "bypass", Level: lvl, Title: title, Detail: detail, Evidence: "set-cookie: " + strings.Join(originCookies, ", ")})
	}
	if len(edgeCookies) > 0 {
		add(CacheFinding{Area: "bypass", Level: "info", Title: "Cloudflare edge cookies don't affect caching",
			Detail:   "These cookies are added by Cloudflare itself (Bot Management, rate limiting, load balancing, challenges) after the cache, not by the origin.",
			Evidence: "set-cookie: " + strings.Join(edgeCookies, ", ")})
	}
	if p := present(d, "private", "no-store"); len(p) > 0 {
		lvl, detail := "info", "private means only the browser may store it; no-store means nobody may."
		switch res.Pattern {
		case "bypass", "always-miss":
			lvl = "bad"
			causes++
		case "hit", "warmed":
			lvl = "warn"
			detail += " It is cached anyway, so an Edge Cache TTL rule that ignores the origin's Cache-Control (or a Worker) is overriding it — check that's intended for private content."
		}
		add(CacheFinding{Area: "bypass", Level: lvl, Title: strings.Join(p, " / ") + " — not stored by shared caches", Detail: detail, Evidence: name + ": " + val})
	}
	if nc := present(d, "no-cache"); len(nc) > 0 || hasZero(d, "max-age") || hasZero(d, "s-maxage") {
		lvl := "info"
		if bypass {
			lvl = "warn"
			causes++
		}
		title := "Must revalidate every request (no-cache / zero max-age)"
		detail := "A cache may keep it but has to check with the origin before every reuse."
		if cf {
			detail = "With Origin Cache Control (always on for Free, Pro and Business) Cloudflare stores it and revalidates every request, so expect EXPIRED or REVALIDATED; with Origin Cache Control off (an Enterprise option) it isn't cached and shows BYPASS."
		}
		add(CacheFinding{Area: "bypass", Level: lvl, Title: title, Detail: detail, Evidence: name + ": " + val})
	}
	if auth := hdrs(reqHeaders).get("authorization"); auth != "" {
		allowed := present(d, "public", "s-maxage", "must-revalidate")
		lvl, title := "warn", "Authorization request header — not cached"
		detail := "Responses to requests with Authorization are only cached by shared caches when the response has public, s-maxage or must-revalidate."
		if len(allowed) > 0 {
			lvl, title = "info", "Authorization request header, allowed by "+strings.Join(allowed, " / ")
		} else if bypass || res.Pattern == "always-miss" {
			lvl = "bad"
			causes++
		}
		add(CacheFinding{Area: "bypass", Level: lvl, Title: title, Detail: detail, Evidence: "request authorization: (set) · " + name + ": " + orDash(val)})
	}
	if cf && last.Status > 0 {
		if _, ok := cfDefaultTTL[last.Status]; !ok && last.Norm != "HIT" {
			lvl := "info"
			if bypass || res.Pattern == "always-miss" {
				lvl = "warn"
				causes++
			}
			add(CacheFinding{Area: "bypass", Level: lvl, Title: fmt.Sprintf("Status %d isn't cached by default", last.Status),
				Detail: "Cloudflare caches 200, 206, 301 (120 min), 302, 303 (20 min), 404 and 410 (3 min) by default; other statuses need a Cache Rule's status-code TTL.", Evidence: fmt.Sprintf("status %d", last.Status)})
		}
	}

	// ---- Vary ----
	varyVals := map[string]bool{}
	var vary []string
	for _, t := range tries {
		for _, v := range strings.Split(t.Vary, ",") {
			v = strings.TrimSpace(v)
			if v != "" && !varyVals[strings.ToLower(v)] {
				varyVals[strings.ToLower(v)] = true
				vary = append(vary, v)
			}
		}
	}
	if len(vary) > 0 {
		ev := "vary: " + strings.Join(vary, ", ")
		var others []string
		for _, v := range vary {
			if lv := strings.ToLower(v); lv != "accept-encoding" && lv != "*" {
				others = append(others, v)
			}
		}
		switch {
		case varyVals["*"]:
			if cf {
				causes++
			}
			add(CacheFinding{Area: "vary", Level: "bad", Title: "Vary: * — never cached", Detail: "A response with Vary: * always bypasses Cloudflare's cache, whatever the Vary configuration, and can't be reused by any shared cache.", Evidence: ev})
		case cf && len(others) > 0:
			add(CacheFinding{Area: "vary", Level: "info", Title: "Cloudflare ignores Vary: " + strings.Join(others, ", ") + " by default",
				Detail:   "By default every visitor shares one cached copy whatever these request headers are. A Cache Rule's Vary setting (all plans) can normalise, pass through or bypass on them, and Vary for Images handles Accept for image formats. Without that, a per-" + strings.Join(others, "/") + " response would be served to everyone.",
				Evidence: ev})
		case !cf && len(others) > 0:
			lvl := "info"
			for _, v := range others {
				if lv := strings.ToLower(v); lv == "user-agent" || lv == "cookie" {
					lvl = "warn"
				}
			}
			add(CacheFinding{Area: "vary", Level: lvl, Title: "Cache key varies on " + strings.Join(others, ", "),
				Detail: "Shared caches store a separate copy per distinct value of these request headers; User-Agent or Cookie fragments the cache badly.", Evidence: ev})
		}
		if varyVals["accept-encoding"] && cf {
			add(CacheFinding{Area: "vary", Level: "ok", Title: "Vary: Accept-Encoding is handled by Cloudflare",
				Detail: "Cloudflare controls compression itself: it fetches gzip or br from the origin and re-compresses per visitor, so this doesn't split the cache.", Evidence: ev})
		}
	}
	if bypass && causes == 0 {
		add(CacheFinding{Area: "bypass", Level: "warn", Title: "No bypass reason visible in the response",
			Detail:   "Nothing in the headers explains the BYPASS. Likely a Cache Rule with 'Bypass cache' or bypass-on-cookie, a Worker, or an object over the size limit (512 MB on Free–Business).",
			Evidence: statusEv(last)})
	}

	// ---- edge TTL ----
	res.TTL = edgeTTL(last, cf)
	zeroTTL := res.TTL.Seconds != nil && *res.TTL.Seconds == 0 || hasAny(d, "no-cache") // private/no-store: see bypass finding
	if cf && zeroTTL && count("HIT") > 0 {
		add(CacheFinding{Area: "ttl", Level: "warn", Title: "Served as HIT although the origin's headers say not to reuse it",
			Detail:   "The governing header allows no edge reuse without revalidation, yet Cloudflare answered from cache. An Edge Cache TTL Cache Rule (\"ignore cache-control header and use this TTL\"), a Page Rule or a Worker is overriding the origin's lifetime.",
			Evidence: name + ": " + val + " · " + statusEv(last)})
	}
	if res.TTL.Seconds != nil {
		title := "Edge TTL " + HumanSeconds(*res.TTL.Seconds)
		if res.TTL.Remaining != nil {
			title += fmt.Sprintf(" (≈%s left, age %ss)", HumanSeconds(*res.TTL.Remaining), last.Age)
		}
		add(CacheFinding{Area: "ttl", Level: "info", Title: title, Detail: strings.Join(res.TTL.Notes, " "), Evidence: res.TTL.Source})
	} else {
		add(CacheFinding{Area: "ttl", Level: "info", Title: "No edge TTL from the headers", Detail: strings.Join(res.TTL.Notes, " "), Evidence: res.TTL.Source})
	}
	if !cf && val != "" {
		add(CacheFinding{Area: "directives", Level: "info", Title: "Caching directives (" + name + ")", Detail: describeDirectives(d), Evidence: name + ": " + val})
	}

	// ---- cache key: query string ----
	if bt := okTries(res.Bust); len(bt) > 0 {
		b1 := bt[0]
		ev := "bust " + b1.URL + " → " + orDash(b1.Norm)
		if len(bt) > 1 {
			ev += " → " + orDash(bt[1].Norm)
		}
		mainCached := last.Norm == "HIT"
		switch {
		case b1.Norm == "MISS" || b1.Norm == "EXPIRED":
			detail := "The same path with an extra query parameter was a separate cache entry, because the full query string is part of the default cache key."
			if len(bt) > 1 && bt[1].Norm == "HIT" {
				detail += " The second bust request was a HIT, so that new key was cached too."
			}
			if mainCached {
				detail += " Unique query strings (cache busters, tracking parameters) each cost an origin fetch; a Cache Rule can ignore or sort the query string."
			}
			add(CacheFinding{Area: "key", Level: "ok", Title: "Query string is part of the cache key", Detail: detail, Evidence: ev})
		case b1.Norm == "HIT":
			add(CacheFinding{Area: "key", Level: "info", Title: "Query string ignored by the cache key",
				Detail: "A never-seen query parameter was still a HIT, so the cache key ignores the query string (or this parameter) — a Cache Rule's cache-key setting, the 'Ignore query string' caching level, or a Worker caching under its own key.", Evidence: ev})
		default:
			add(CacheFinding{Area: "key", Level: "info", Title: "Cache-key test inconclusive", Detail: "The bust request wasn't cached either way (" + orDash(b1.Norm) + "), so it shows nothing about the key.", Evidence: ev})
		}
	}

	// ---- Accept-Encoding ----
	if et := okTries(res.Encodings); len(et) > 0 {
		var parts []string
		statuses := map[string]bool{}
		mismatch := []string{}
		for _, t := range et {
			ce := firstNonEmpty(t.ContentEncoding, "identity")
			parts = append(parts, fmt.Sprintf("%s → %s %s (%s)", t.AcceptEncoding, orDash(t.Norm), ce, humanBytes(t.WireBytes)))
			statuses[t.Norm] = true
			if t.AcceptEncoding == "identity" && t.ContentEncoding != "" && !strings.EqualFold(t.ContentEncoding, "identity") {
				mismatch = append(mismatch, "identity got "+t.ContentEncoding)
			}
			if (t.AcceptEncoding == "gzip" || t.AcceptEncoding == "br") && t.ContentEncoding != "" && !strings.EqualFold(t.ContentEncoding, t.AcceptEncoding) {
				mismatch = append(mismatch, t.AcceptEncoding+" got "+t.ContentEncoding)
			}
		}
		ev := strings.Join(parts, " · ")
		switch {
		case len(statuses) == 1 && statuses["HIT"]:
			detail := "Every encoding was a HIT"
			if cf {
				detail += ": Cloudflare keeps one cached object and compresses it per visitor's Accept-Encoding, so encodings don't fragment the cache"
			}
			add(CacheFinding{Area: "encoding", Level: "ok", Title: "One cached copy serves gzip, br and identity", Detail: detail + ".", Evidence: ev})
		case len(statuses) > 1:
			add(CacheFinding{Area: "encoding", Level: "info", Title: "Cache result differs by Accept-Encoding",
				Detail: "Different encodings got different cache results, so they're cached as separate variants (or the variants were fetched at different times). Expect one origin fetch per encoding.", Evidence: ev})
		default:
			add(CacheFinding{Area: "encoding", Level: "info", Title: "Accept-Encoding comparison", Evidence: ev})
		}
		if len(mismatch) > 0 {
			add(CacheFinding{Area: "encoding", Level: "warn", Title: "Content-Encoding doesn't match what was asked for", Detail: strings.Join(mismatch, "; ") + ".", Evidence: ev})
		}
		var strong, weak bool
		var etags []string
		for _, t := range et {
			if t.ETag == "" {
				continue
			}
			etags = append(etags, t.AcceptEncoding+" etag "+t.ETag)
			if strings.HasPrefix(t.ETag, "W/") {
				weak = true
			} else {
				strong = true
			}
		}
		if cf && strong && weak {
			add(CacheFinding{Area: "encoding", Level: "info", Title: "Strong ETag weakened when compressed",
				Detail: "Cloudflare turns strong ETags into weak ones (W/) when it compresses a response; enable Respect Strong ETags if byte-exact validators matter.", Evidence: strings.Join(etags, " · ")})
		}
	}

	// ---- summary flags ----
	lvl := map[string]string{"warmed": "ok", "hit": "ok", "dynamic": "info", "bypass": "warn", "always-miss": "warn", "mixed": "warn", "none": "info", "revalidating": "info", "uncached": "info"}[res.Pattern]
	res.Flags = append(res.Flags, Flag{Level: firstNonEmpty(lvl, "info"), Text: res.Progression})
	if res.TTL != nil && res.TTL.Seconds != nil {
		res.Flags = append(res.Flags, Flag{Level: "info", Text: "Edge TTL " + HumanSeconds(*res.TTL.Seconds)})
	}
	if len(res.Colos) > 1 {
		res.Flags = append(res.Flags, Flag{Level: "warn", Text: "Colos " + strings.Join(res.Colos, ", ")})
	}
	for _, f := range res.Findings {
		if f.Level == "bad" {
			res.Flags = append(res.Flags, Flag{Level: "bad", Text: f.Title})
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool { return areaRank(res.Findings[i].Area) < areaRank(res.Findings[j].Area) })
}

func areaRank(a string) int {
	for i, x := range []string{"status", "bypass", "eligibility", "ttl", "directives", "vary", "key", "encoding"} {
		if x == a {
			return i
		}
	}
	return 99
}

func hasZero(d map[string]string, k string) bool {
	n, ok := secs(d, k)
	return ok && n == 0
}

func genericStatusMeaning(s string) string {
	switch s {
	case "EXPIRED":
		return "The cached copy was stale and was refreshed from the origin."
	case "REVALIDATED":
		return "The cached copy was revalidated with the origin and reused."
	case "STALE":
		return "A stale cached copy was served."
	case "UPDATING":
		return "A stale copy was served while the cache refreshes it."
	}
	return "The cache didn't consider this response."
}

func describeDirectives(d map[string]string) string {
	notes := map[string]string{
		"public":                 "any cache may store it",
		"private":                "only the browser may store it",
		"no-store":               "nobody may store it",
		"no-cache":               "may be stored but must be revalidated before every reuse",
		"must-revalidate":        "must not be served stale once expired",
		"proxy-revalidate":       "shared caches must not serve it stale",
		"immutable":              "won't change while fresh (browsers skip revalidation)",
		"stale-while-revalidate": "may be served stale while refreshing in the background",
		"stale-if-error":         "may be served stale if the origin errors",
		"no-transform":           "intermediaries must not modify the body",
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		v := d[k]
		switch k {
		case "max-age":
			if n, ok := secs(d, k); ok {
				out = append(out, "max-age="+v+": fresh for "+HumanSeconds(n)+" (browsers, and shared caches without s-maxage)")
			}
		case "s-maxage":
			if n, ok := secs(d, k); ok {
				out = append(out, "s-maxage="+v+": fresh for "+HumanSeconds(n)+" in shared caches (CDNs), overriding max-age")
			}
		default:
			if n, ok := notes[k]; ok {
				label := k
				if v != "" {
					label += "=" + v
				}
				out = append(out, label+": "+n)
			}
		}
	}
	return strings.Join(out, "; ")
}

func humanBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.2f MB", float64(n)/(1<<20))
}
