package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// loopServer serves redirects from a table path -> Location (relative to the
// server; "SELF" = the request URL). cf adds Cloudflare headers.
func loopServer(t *testing.T, routes map[string]string, cf bool, cookie string, hits *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		if cf {
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("CF-Ray", "8f00000000000000-LHR")
			w.Header().Add("Set-Cookie", "__cf_bm=abc; Path=/") // edge cookie: must not count as the origin's
		}
		if cookie != "" {
			w.Header().Add("Set-Cookie", cookie+"=1; Path=/")
		}
		loc, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
			return
		}
		if loc == "SELF" {
			loc = "http://" + r.Host + r.URL.RequestURI()
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(301)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRedirectLoopFollowed(t *testing.T) {
	cases := []struct {
		name      string
		routes    map[string]string
		cf        bool
		cookie    string
		start     string
		wantKind  string
		wantHops  int
		wantCause string // substring; "" = no cause expected
	}{
		{"self loop", map[string]string{"/a": "SELF"}, false, "", "/a", "self", 1, ""},
		{"two-step cycle", map[string]string{"/a": "/b", "/b": "/a"}, false, "", "/a", "cycle", 2, "conflicting rules"},
		{"enter loop later", map[string]string{"/start": "/a", "/a": "/b", "/b": "/a"}, false, "", "/start", "cycle", 3, "conflicting rules"},
		{"cookie check loop", map[string]string{"/a": "SELF"}, false, "session", "/a", "self", 1, "cookie"},
		{"cloudflare self loop over http has no Flexible cause", map[string]string{"/a": "SELF"}, true, "", "/a", "self", 1, ""},
		{"no loop", map[string]string{"/a": "/b", "/b": "/c"}, false, "", "/a", "", 3, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var hits int32
			srv := loopServer(t, c.routes, c.cf, c.cookie, &hits)
			res := Do(context.Background(), RequestSpec{URL: srv.URL + c.start, FollowRedirects: true})
			if len(res.Hops) != c.wantHops {
				t.Fatalf("hops = %d, want %d (%s)", len(res.Hops), c.wantHops, res.Error)
			}
			if int(hits) != c.wantHops {
				t.Fatalf("server saw %d requests, want %d (should stop before re-requesting)", hits, c.wantHops)
			}
			if c.wantKind == "" {
				if res.RedirectLoop != nil || res.Error != "" {
					t.Fatalf("unexpected loop: %+v %s", res.RedirectLoop, res.Error)
				}
				return
			}
			l := res.RedirectLoop
			if l == nil || l.Kind != c.wantKind || !l.Followed || l.Cloudflare != c.cf {
				t.Fatalf("loop = %+v", l)
			}
			if !strings.HasPrefix(res.Error, "Redirect loop") {
				t.Fatalf("error = %q", res.Error)
			}
			if l.Cycle[0] != l.Cycle[len(l.Cycle)-1] {
				t.Fatalf("cycle should end where it began: %v", l.Cycle)
			}
			fl := res.Final().Detect.Flags
			if len(fl) == 0 || fl[0].Level != "bad" || !strings.HasPrefix(fl[0].Text, "Redirect loop") {
				t.Fatalf("flags = %+v", fl)
			}
			if c.wantCause == "" && l.Cause != "" || !strings.Contains(l.Cause, c.wantCause) {
				t.Fatalf("cause = %q, want ~%q", l.Cause, c.wantCause)
			}
		})
	}
}

func cfHop(u string, status int, loc string, cookies ...string) Hop {
	h := hs("server", "cloudflare", "cf-ray", "abc-LHR")
	for _, c := range cookies {
		h = append(h, Header{Name: "set-cookie", Value: c + "=1"})
	}
	if loc != "" {
		h = append(h, Header{Name: "location", Value: loc})
	}
	return Hop{URL: u, Status: status, Location: loc, Headers: h, Detect: Detect(status, h, "", "")}
}

func TestClassifyLoop(t *testing.T) {
	cases := []struct {
		name  string
		hops  []Hop
		kind  string
		cause string
	}{
		{"cloudflare https self = Flexible", []Hop{cfHop("https://x.test/", 301, "https://x.test/")}, "self", causeFlexible},
		{"edge cookie ignored", []Hop{cfHop("https://x.test/", 301, "https://x.test/", "__cf_bm", "_cfuvid")}, "self", causeFlexible},
		{"origin cookie = cookie check", []Hop{cfHop("https://x.test/", 302, "https://x.test/", "sess")}, "self", causeCookie},
		{"https-http-https ping-pong", []Hop{cfHop("https://x.test/p", 301, "http://x.test/p"), cfHop("http://x.test/p", 301, "https://x.test/p")}, "scheme-flip", causeSchemeFlip},
		{"default ports are the same URL", []Hop{cfHop("https://x.test:443/p", 301, "http://x.test:80/p"), cfHop("http://x.test/p", 301, "https://x.test/p")}, "scheme-flip", causeSchemeFlip},
		{"host flip is a cycle", []Hop{cfHop("https://x.test/", 301, "https://www.x.test/"), cfHop("https://www.x.test/", 301, "https://x.test/")}, "cycle", "conflicting rules"},
		{"non-cloudflare self has no Flexible cause", []Hop{{URL: "https://x.test/", Status: 301, Location: "https://x.test/"}}, "self", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := classifyLoop(c.hops, true)
			if l.Kind != c.kind {
				t.Fatalf("kind %q want %q", l.Kind, c.kind)
			}
			if c.cause == "" && l.Cause != "" || !strings.Contains(l.Cause, c.cause) {
				t.Fatalf("cause %q want ~%q", l.Cause, c.cause)
			}
		})
	}
}

func TestNoteSelfRedirect(t *testing.T) {
	cases := []struct {
		name     string
		hop      Hop
		reqURL   string
		wantLoop bool
		level    string
		cause    string
	}{
		{"cf self https", cfHop("https://x.test/a?q=1", 308, "/a?q=1"), "https://x.test/a?q=1", true, "warn", causeFlexible},
		{"cf to other path", cfHop("https://x.test/a", 301, "/b"), "https://x.test/a", false, "", ""},
		{"cf http to https is fine", cfHop("http://x.test/", 301, "https://x.test/"), "http://x.test/", false, "", ""},
		{"200 with location ignored", cfHop("https://x.test/", 200, "https://x.test/"), "https://x.test/", false, "", ""},
		{"non-cf self with cookie", Hop{URL: "https://x.test/", Status: 302, Location: "https://x.test/", Headers: hs("set-cookie", "s=1")}, "https://x.test/", true, "info", causeCookie},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := &RequestResult{Hops: []Hop{c.hop}}
			u, _ := url.Parse(c.reqURL)
			noteSelfRedirect(res, u)
			if (res.RedirectLoop != nil) != c.wantLoop {
				t.Fatalf("loop = %+v", res.RedirectLoop)
			}
			if !c.wantLoop {
				return
			}
			if res.RedirectLoop.Followed || res.Error != "" {
				t.Fatalf("not-followed loop must not set an error: %+v %q", res.RedirectLoop, res.Error)
			}
			fl := res.Hops[0].Detect.Flags
			if fl[0].Level != c.level || res.RedirectLoop.Cause != c.cause {
				t.Fatalf("flags %+v cause %q", fl, res.RedirectLoop.Cause)
			}
		})
	}
}

func TestDoFlagsSelfRedirectWithoutFollowing(t *testing.T) {
	var hits int32
	srv := loopServer(t, map[string]string{"/a": "SELF"}, true, "", &hits)
	res := Do(context.Background(), RequestSpec{URL: srv.URL + "/a"})
	if res.RedirectLoop == nil || res.RedirectLoop.Kind != "self" || res.RedirectLoop.Followed {
		t.Fatalf("loop = %+v", res.RedirectLoop)
	}
	if fl := res.Final().Detect.Flags; fl[0].Text != "Likely redirect loop: Location points back to this URL" {
		t.Fatalf("flags %+v", fl)
	}
}
