package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// cacheSrv emulates a cache: per request-URI hit counter; status(n) gives the
// cache status for the nth request (0-based) to that URI.
type cacheSrv struct {
	cf      bool
	status  func(n int, r *http.Request) string
	headers map[string]string
	cookies []string
	code    int
}

func (c cacheSrv) start(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n := seen[r.URL.RequestURI()]
		seen[r.URL.RequestURI()]++
		mu.Unlock()
		hd := w.Header()
		if c.cf {
			hd.Set("Server", "cloudflare")
			hd.Set("CF-Ray", "8f0000000000000a-LHR")
		}
		st := c.status(n, r)
		if st != "" {
			if c.cf {
				hd.Set("CF-Cache-Status", st)
			} else {
				hd.Set("X-Cache", st)
			}
		}
		for k, v := range c.headers {
			hd.Set(k, v)
		}
		for _, ck := range c.cookies {
			hd.Add("Set-Cookie", ck+"=v; Path=/")
		}
		if ae := r.Header.Get("Accept-Encoding"); ae == "gzip" || ae == "br" {
			hd.Set("Content-Encoding", ae)
			if et := hd.Get("ETag"); et != "" && !strings.HasPrefix(et, "W/") {
				hd.Set("ETag", "W/"+et)
			}
		}
		code := c.code
		if code == 0 {
			code = 200
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte("body"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func missThenHit(n int, _ *http.Request) string {
	if n == 0 {
		return "MISS"
	}
	return "HIT"
}

func always(s string) func(int, *http.Request) string {
	return func(int, *http.Request) string { return s }
}

func findArea(r *CacheResult, area, titleSub string) *CacheFinding {
	for i, f := range r.Findings {
		exact, ok := strings.CutPrefix(titleSub, "=")
		if f.Area == area && (ok && f.Title == exact || !ok && strings.Contains(f.Title, titleSub)) {
			return &r.Findings[i]
		}
	}
	return nil
}

func TestCacheCheck(t *testing.T) {
	type want struct {
		area, title, level, evidence string
	}
	cases := []struct {
		name        string
		srv         cacheSrv
		path        string
		reqHeaders  []Header
		bust        bool
		encodings   bool
		pattern     string
		progression string
		finds       []want
		ttl         int64 // -1 = no TTL expected
	}{
		{name: "cloudflare MISS then HIT on a .js",
			srv:  cacheSrv{cf: true, status: missThenHit, headers: map[string]string{"Cache-Control": "public, max-age=3600", "Age": "20"}},
			path: "/app.js", pattern: "warmed", progression: "MISS → HIT → HIT", ttl: 3600,
			finds: []want{{"status", "Cached: MISS → HIT → HIT", "ok", "cf-cache-status: HIT"}, {"eligibility", ".js is in Cloudflare's default", "ok", "path /app.js"},
				{"ttl", "Edge TTL 1h (≈59m 40s left", "info", "Cache-Control: public, max-age=3600"}}},
		{name: "cloudflare DYNAMIC html page",
			srv:  cacheSrv{cf: true, status: always("DYNAMIC"), headers: map[string]string{"Content-Type": "text/html"}},
			path: "/", pattern: "dynamic", progression: "DYNAMIC → DYNAMIC → DYNAMIC", ttl: 7200,
			finds: []want{{"status", "Always DYNAMIC", "info", "cf-cache-status: DYNAMIC"}, {"eligibility", "Not a default cacheable file type (no file extension)", "info", "content-type text/html"}}},
		{name: "cloudflare DYNAMIC on a default extension",
			srv:  cacheSrv{cf: true, status: always("DYNAMIC")},
			path: "/logo.png", pattern: "dynamic", ttl: 7200,
			finds: []want{{"eligibility", ".png is normally cached, but this was DYNAMIC", "warn", "path /logo.png"}}},
		{name: "cloudflare BYPASS from origin Set-Cookie, edge cookie ignored",
			srv:  cacheSrv{cf: true, status: always("BYPASS"), cookies: []string{"__cf_bm", "session"}},
			path: "/a.css", pattern: "bypass", ttl: 7200,
			finds: []want{{"bypass", "Set-Cookie on the response prevents caching", "bad", "set-cookie: session"}, {"bypass", "edge cookies", "info", "set-cookie: __cf_bm"}}},
		{name: "cloudflare BYPASS from private",
			srv:  cacheSrv{cf: true, status: always("BYPASS"), headers: map[string]string{"Cache-Control": "private, max-age=60"}},
			path: "/a.css", pattern: "bypass", ttl: -1,
			finds: []want{{"bypass", "private — not stored", "bad", "Cache-Control: private, max-age=60"}}},
		{name: "cloudflare-cdn-cache-control wins over cache-control",
			srv:  cacheSrv{cf: true, status: missThenHit, headers: map[string]string{"Cloudflare-CDN-Cache-Control": "no-store", "Cache-Control": "public, max-age=600"}},
			path: "/a.css", pattern: "warmed", ttl: -1,
			finds: []want{{"bypass", "no-store — not stored", "warn", "Cloudflare-CDN-Cache-Control: no-store"}}},
		{name: "cloudflare BYPASS with no visible reason",
			srv:  cacheSrv{cf: true, status: always("BYPASS"), headers: map[string]string{"Cache-Control": "public, max-age=60"}},
			path: "/a.css", pattern: "bypass", ttl: 60,
			finds: []want{{"bypass", "No bypass reason visible", "warn", "cf-cache-status: BYPASS"}}},
		{name: "authorization request header",
			srv:        cacheSrv{cf: true, status: always("BYPASS"), headers: map[string]string{"Cache-Control": "max-age=60"}},
			reqHeaders: []Header{{Name: "Authorization", Value: "Bearer x"}},
			path:       "/a.css", pattern: "bypass", ttl: 60,
			finds: []want{{"bypass", "Authorization request header — not cached", "bad", "request authorization: (set)"}}},
		{name: "authorization allowed by s-maxage",
			srv:        cacheSrv{cf: true, status: missThenHit, headers: map[string]string{"Cache-Control": "s-maxage=120, max-age=10"}},
			reqHeaders: []Header{{Name: "Authorization", Value: "Bearer x"}},
			path:       "/a.css", pattern: "warmed", ttl: 120,
			finds: []want{{"bypass", "allowed by s-maxage", "info", ""}, {"ttl", "Edge TTL 2m", "info", "Cache-Control: s-maxage=120, max-age=10"}}},
		{name: "vary star",
			srv:  cacheSrv{cf: true, status: always("BYPASS"), headers: map[string]string{"Vary": "*"}},
			path: "/a.css", pattern: "bypass",
			ttl:   7200,
			finds: []want{{"vary", "Vary: * — never cached", "bad", "vary: *"}}},
		{name: "vary user-agent ignored by cloudflare",
			srv:  cacheSrv{cf: true, status: missThenHit, headers: map[string]string{"Vary": "Accept-Encoding, User-Agent"}},
			path: "/a.css", pattern: "warmed", ttl: 7200,
			finds: []want{{"vary", "Cloudflare ignores Vary: User-Agent", "info", "vary: Accept-Encoding, User-Agent"}, {"vary", "Vary: Accept-Encoding is handled", "ok", ""}}},
		{name: "expired then revalidated",
			srv: cacheSrv{cf: true, status: func(n int, _ *http.Request) string {
				return []string{"EXPIRED", "REVALIDATED", "HIT"}[n%3]
			}, headers: map[string]string{"Cache-Control": "max-age=0", "ETag": `"abc"`}},
			path: "/a.css", pattern: "warmed", ttl: 0,
			finds: []want{{"status", "=EXPIRED", "info", "cf-cache-status: EXPIRED"}, {"status", "=REVALIDATED", "info", ""}, {"bypass", "Must revalidate every request", "info", "Cache-Control: max-age=0"}}},
		{name: "HIT despite max-age=0 means an override",
			srv:  cacheSrv{cf: true, status: always("HIT"), headers: map[string]string{"Cache-Control": "public, max-age=0, must-revalidate"}},
			path: "/favicon.ico", pattern: "hit", ttl: 0,
			finds: []want{{"ttl", "Served as HIT although", "warn", "Cache-Control: public, max-age=0, must-revalidate · cf-cache-status: HIT"}}},
		{name: "challenge response",
			srv:  cacheSrv{cf: true, status: always(""), code: 403, headers: map[string]string{"cf-mitigated": "challenge"}},
			path: "/", pattern: "none", ttl: -1,
			finds: []want{{"status", "block or challenge (Cloudflare: Challenge (challenge))", "warn", "status 403"}, {"status", "No cache status header", "warn", ""}}},
		{name: "500 isn't cached by default",
			srv:  cacheSrv{cf: true, status: always("MISS"), code: 500},
			path: "/a.css", pattern: "always-miss", ttl: -1,
			finds: []want{{"status", "Always MISS", "warn", ""}, {"bypass", "Status 500 isn't cached by default", "warn", "status 500"}}},
		{name: "query string is part of the key",
			srv:  cacheSrv{cf: true, status: missThenHit},
			path: "/a.css", bust: true, pattern: "warmed", ttl: 7200,
			finds: []want{{"key", "Query string is part of the cache key", "ok", "?wrcb="}}},
		{name: "query string ignored",
			srv:  cacheSrv{cf: true, status: always("HIT")},
			path: "/a.css", bust: true, pattern: "hit", ttl: 7200,
			finds: []want{{"key", "Query string ignored", "info", ""}}},
		{name: "encodings share one copy, ETag weakened",
			srv:  cacheSrv{cf: true, status: always("HIT"), headers: map[string]string{"ETag": `"v1"`}},
			path: "/a.css", encodings: true, pattern: "hit", ttl: 7200,
			finds: []want{{"encoding", "One cached copy serves gzip, br and identity", "ok", "gzip → HIT gzip"}, {"encoding", "Strong ETag weakened", "info", ""}}},
		{name: "cloudfront generic",
			srv: cacheSrv{status: func(n int, _ *http.Request) string {
				if n == 0 {
					return "Miss from cloudfront"
				}
				return "Hit from cloudfront"
			}, headers: map[string]string{"Cache-Control": "public, s-maxage=300, max-age=60"}},
			path: "/", pattern: "warmed", progression: "MISS → HIT → HIT", ttl: 300,
			finds: []want{{"directives", "Caching directives (Cache-Control)", "info", "Cache-Control: public, s-maxage=300, max-age=60"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := c.srv.start(t)
			res := CacheCheck(context.Background(), CacheSpec{URL: srv.URL + c.path, DelayMs: -1, Headers: c.reqHeaders, Bust: c.bust, SkipEncodings: !c.encodings})
			if res.Error != "" {
				t.Fatalf("error %s", res.Error)
			}
			if len(res.Tries) != 3 {
				t.Fatalf("tries = %d", len(res.Tries))
			}
			if res.Pattern != c.pattern {
				t.Errorf("pattern %q want %q (progression %s)", res.Pattern, c.pattern, res.Progression)
			}
			if c.progression != "" && res.Progression != c.progression {
				t.Errorf("progression %q want %q", res.Progression, c.progression)
			}
			if res.Cloudflare != c.srv.cf {
				t.Errorf("cloudflare = %v", res.Cloudflare)
			}
			if c.ttl < 0 && res.TTL.Seconds != nil {
				t.Errorf("ttl %d, want none (%s)", *res.TTL.Seconds, res.TTL.Source)
			}
			if c.ttl >= 0 && (res.TTL.Seconds == nil || *res.TTL.Seconds != c.ttl) {
				t.Errorf("ttl %v want %d (%s)", res.TTL.Seconds, c.ttl, res.TTL.Source)
			}
			if c.bust && len(res.Bust) != 2 {
				t.Errorf("bust tries = %d", len(res.Bust))
			}
			if c.encodings && len(res.Encodings) != 3 {
				t.Errorf("encoding tries = %d", len(res.Encodings))
			}
			for _, w := range c.finds {
				f := findArea(res, w.area, w.title)
				if f == nil {
					t.Errorf("missing finding %s/%q in %+v", w.area, w.title, res.Findings)
					continue
				}
				if f.Level != w.level || !strings.Contains(f.Evidence, w.evidence) {
					t.Errorf("finding %q: level %s evidence %q, want %s ~%q", f.Title, f.Level, f.Evidence, w.level, w.evidence)
				}
			}
		})
	}
}

func TestEdgeTTLPrecedence(t *testing.T) {
	cases := []struct {
		name   string
		try    CacheTry
		cf     bool
		want   int64 // -1 none
		source string
	}{
		{"cloudflare-cdn-cache-control first", CacheTry{Status: 200, CFCDNCacheControl: "max-age=600", CDNCacheControl: "max-age=300", CacheControl: "s-maxage=100, max-age=50"}, true, 600, "Cloudflare-CDN-Cache-Control: max-age=600"},
		{"cloudflare-cdn-cache-control ignored by other CDNs", CacheTry{Status: 200, CFCDNCacheControl: "max-age=600", CDNCacheControl: "max-age=300"}, false, 300, "CDN-Cache-Control: max-age=300"},
		{"cdn-cache-control over cache-control", CacheTry{Status: 200, CDNCacheControl: "max-age=300", CacheControl: "s-maxage=100"}, true, 300, "CDN-Cache-Control"},
		{"s-maxage over max-age", CacheTry{Status: 200, CacheControl: "max-age=50, s-maxage=100"}, true, 100, "Cache-Control: max-age=50, s-maxage=100"},
		{"max-age", CacheTry{Status: 200, CacheControl: "public, max-age=50"}, true, 50, "Cache-Control"},
		{"expires minus date", CacheTry{Status: 200, Expires: "Thu, 05 Nov 2026 20:00:00 GMT", Date: "Thu, 05 Nov 2026 19:00:00 GMT"}, true, 3600, "Expires:"},
		{"expires ignored when cache-control present", CacheTry{Status: 200, CacheControl: "max-age=10", Expires: "Thu, 05 Nov 2026 20:00:00 GMT", Date: "Thu, 05 Nov 2026 19:00:00 GMT"}, true, 10, "Cache-Control"},
		{"cloudflare default for 200", CacheTry{Status: 200}, true, 7200, "Cloudflare default for status 200"},
		{"cloudflare default for 302", CacheTry{Status: 302}, true, 1200, "status 302"},
		{"cloudflare default for 404", CacheTry{Status: 404}, true, 180, "status 404"},
		{"500 not cached", CacheTry{Status: 500}, true, -1, "status 500 isn't cached by default"},
		{"no-store", CacheTry{Status: 200, CacheControl: "no-store, max-age=60"}, true, -1, "Cache-Control: no-store, max-age=60"},
		{"generic no headers", CacheTry{Status: 200}, false, -1, "no freshness headers"},
		{"quoted and spaced directives", CacheTry{Status: 200, CacheControl: ` Public , S-MaxAge="90" `}, true, 90, "Cache-Control"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := edgeTTL(c.try, c.cf)
			if c.want < 0 {
				if e.Seconds != nil {
					t.Fatalf("got %d, want none", *e.Seconds)
				}
			} else if e.Seconds == nil || *e.Seconds != c.want {
				t.Fatalf("got %v want %d (%s)", e.Seconds, c.want, e.Source)
			}
			if !strings.Contains(e.Source, c.source) {
				t.Fatalf("source %q want ~%q", e.Source, c.source)
			}
		})
	}
}

func TestNormCacheStatus(t *testing.T) {
	cases := map[string]string{
		"HIT": "HIT", "hit": "HIT", "Hit from cloudfront": "HIT", "Miss from cloudfront": "MISS", "RefreshHit from cloudfront": "EXPIRED",
		"TCP_MISS": "MISS", "MISS, HIT": "HIT", "HIT, MISS": "MISS", "DYNAMIC": "DYNAMIC", "BYPASS": "BYPASS", "PASS": "BYPASS",
		"REVALIDATED": "REVALIDATED", "UPDATING": "UPDATING", "STALE": "STALE", "EXPIRED": "EXPIRED", "NONE": "NONE", "": "", "weird": "WEIRD",
	}
	for in, want := range cases {
		if got := normCacheStatus(in); got != want {
			t.Errorf("normCacheStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCacheSpecLimits(t *testing.T) {
	calls := 0
	do := func(_ context.Context, rs RequestSpec) *RequestResult {
		calls++
		return &RequestResult{Spec: rs, Hops: []Hop{{URL: rs.URL, Status: 200}}}
	}
	res := cacheCheck(context.Background(), do, CacheSpec{URL: "example.com/x", Tries: 50, DelayMs: -5, SkipEncodings: true})
	if len(res.Tries) != maxCacheTries || calls != maxCacheTries || res.Spec.DelayMs != 0 {
		t.Fatalf("tries %d calls %d delay %d", len(res.Tries), calls, res.Spec.DelayMs)
	}
	if res.URL != "https://example.com/x" || res.Pattern != "none" {
		t.Fatalf("url %q pattern %q", res.URL, res.Pattern)
	}
	bad := cacheCheck(context.Background(), do, CacheSpec{URL: "ftp://x"})
	if bad.Error == "" || bad.Pattern != "error" {
		t.Fatalf("expected invalid URL error, got %+v", bad)
	}
	failing := func(_ context.Context, rs RequestSpec) *RequestResult {
		return &RequestResult{Spec: rs, Error: "dial tcp: refused"}
	}
	fr := cacheCheck(context.Background(), failing, CacheSpec{URL: "https://x.test/", DelayMs: -1, SkipEncodings: true})
	if fr.Pattern != "error" || fr.Error != "dial tcp: refused" || fr.Progression != "ERR → ERR → ERR" {
		t.Fatalf("failing: %+v", fr)
	}
}

func TestBustURL(t *testing.T) {
	for _, in := range []string{"https://x.test/a", "https://x.test/a?b=1"} {
		pu, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		got := bustURL(pu)
		if !strings.HasPrefix(got, in) || !strings.Contains(got, "wrcb=") {
			t.Fatalf("bustURL(%s) = %s", in, got)
		}
		if strings.Contains(in, "?") != strings.Contains(got, "&wrcb=") {
			t.Fatalf("separator wrong: %s", got)
		}
	}
}
