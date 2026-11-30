package probe

import (
	"net/url"
	"strings"
)

// RedirectLoop describes a redirect loop: either one seen while following
// redirects (a URL came round again), or a single response whose Location
// points straight back at the request URL.
type RedirectLoop struct {
	Kind       string   `json:"kind"`  // self | scheme-flip | cycle
	Cycle      []string `json:"cycle"` // URLs in order, ending with the repeated one
	Followed   bool     `json:"followed"`
	Cloudflare bool     `json:"cloudflare"` // every response in the loop came through Cloudflare
	SetsCookie bool     `json:"setsCookie,omitempty"`
	Cause      string   `json:"cause,omitempty"` // likely cause and fix
}

// Cause texts. The Flexible one is the classic Cloudflare loop: the edge
// talks HTTP to the origin, the origin redirects every HTTP request to HTTPS,
// and the visitor (already on HTTPS) is sent to the same URL again.
const (
	causeFlexible   = "SSL/TLS mode Flexible while the origin forces HTTPS — set SSL/TLS mode to Full (strict)"
	causeSchemeFlip = causeFlexible + ". If the origin instead redirects HTTPS to HTTP (e.g. its site URL is http://) while Always Use HTTPS or a redirect rule sends visitors back to HTTPS, make the origin's canonical URL https"
	causeCookie     = "The response sets a cookie and redirects to itself (a cookie check?). Rayscope doesn't carry cookies between hops, so this may not loop in a browser"
)

// redirectStatus reports whether a status is a redirect that carries Location.
func redirectStatus(s int) bool {
	return s == 301 || s == 302 || s == 303 || s == 307 || s == 308
}

// loopKey normalises a request for revisit detection: method plus URL with
// lower-case scheme/host, default port and fragment dropped, empty path "/".
func loopKey(method string, u *url.URL) string {
	return method + " " + normURL(u)
}

func normURL(u *url.URL) string {
	c := *u
	c.Scheme = strings.ToLower(c.Scheme)
	host := strings.ToLower(c.Hostname())
	port := c.Port()
	if port == "" || c.Scheme == "https" && port == "443" || c.Scheme == "http" && port == "80" {
		c.Host = host
		if strings.Contains(host, ":") {
			c.Host = "[" + host + "]"
		}
	} else {
		c.Host = strings.ToLower(c.Host)
	}
	if c.Path == "" {
		c.Path = "/"
	}
	c.Fragment, c.RawFragment, c.User = "", "", nil
	return c.String()
}

// sameIgnoringScheme reports whether two URLs differ at most in scheme (and
// the default port that goes with it).
func sameIgnoringScheme(a, b *url.URL) bool {
	x, y := *a, *b
	x.Scheme, y.Scheme = "https", "https"
	if p := a.Port(); p == "80" || p == "443" {
		x.Host = a.Hostname()
	}
	if p := b.Port(); p == "80" || p == "443" {
		y.Host = b.Hostname()
	}
	return normURL(&x) == normURL(&y)
}

// hopSetsCookie reports whether the response sets a cookie other than the
// ones Cloudflare's edge adds itself (__cf_bm, _cfuvid…).
func hopSetsCookie(h Hop) bool {
	for _, n := range setCookieNames(h.Headers) {
		if !IsEdgeCookie(n) {
			return true
		}
	}
	return false
}

// setCookieNames lists the cookie names in Set-Cookie headers (no values).
func setCookieNames(hs []Header) []string {
	var out []string
	for _, x := range hs {
		if strings.EqualFold(x.Name, "set-cookie") {
			n, _, _ := strings.Cut(x.Value, "=")
			out = append(out, strings.TrimSpace(n))
		}
	}
	return out
}

// IsEdgeCookie reports whether a cookie is one Cloudflare's edge sets itself
// (Bot Management, rate limiting, load balancing, challenges) rather than the
// origin, e.g. __cf_bm, __cflb, __cfruid, _cfuvid, cf_clearance, cf_chl_*.
func IsEdgeCookie(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "__cf") || strings.HasPrefix(n, "cf_") || n == "_cfuvid"
}

// classifyLoop builds the loop description for hops[start:], which ended by
// redirecting back to hops[start].URL.
func classifyLoop(hops []Hop, followed bool) *RedirectLoop {
	l := &RedirectLoop{Followed: followed, Cloudflare: len(hops) > 0}
	var urls []*url.URL
	schemes := map[string]bool{}
	for _, h := range hops {
		l.Cycle = append(l.Cycle, h.URL)
		if h.Detect.CDN != "Cloudflare" {
			l.Cloudflare = false
		}
		if hopSetsCookie(h) {
			l.SetsCookie = true
		}
		if u, err := url.Parse(h.URL); err == nil {
			urls = append(urls, u)
			schemes[strings.ToLower(u.Scheme)] = true
		}
	}
	if len(hops) > 0 {
		l.Cycle = append(l.Cycle, hops[0].URL)
	}
	flip := len(urls) > 1 && schemes["http"] && schemes["https"]
	for i := 1; flip && i < len(urls); i++ {
		flip = sameIgnoringScheme(urls[0], urls[i])
	}
	switch {
	case len(hops) == 1:
		l.Kind = "self"
	case flip:
		l.Kind = "scheme-flip"
	default:
		l.Kind = "cycle"
	}
	switch {
	case l.Cloudflare && l.Kind == "self" && schemes["https"] && !l.SetsCookie:
		l.Cause = causeFlexible
	case l.Cloudflare && l.Kind == "scheme-flip":
		l.Cause = causeSchemeFlip
	case l.Kind == "self" && l.SetsCookie:
		l.Cause = causeCookie
	case l.Kind == "cycle":
		l.Cause = "The redirects form a cycle — look for conflicting rules (e.g. a Cloudflare redirect rule or Page Rule and the origin each choosing a different canonical host or path)"
	}
	return l
}

// LoopKindText is a short human description of a loop kind.
func LoopKindText(kind string) string {
	switch kind {
	case "self":
		return "redirects to itself"
	case "scheme-flip":
		return "HTTP ↔ HTTPS ping-pong"
	}
	return "redirect cycle"
}

// markRedirectLoop records a loop found while following redirects: the hops
// from index start onwards repeat. It sets the result error and prepends a
// "Redirect loop" flag (plus the likely cause) to the last hop.
func markRedirectLoop(res *RequestResult, start int) {
	l := classifyLoop(res.Hops[start:], true)
	res.RedirectLoop = l
	res.Error = "Redirect loop (" + LoopKindText(l.Kind) + "): " + strings.Join(l.Cycle, " → ")
	last := &res.Hops[len(res.Hops)-1]
	fl := []Flag{{Level: "bad", Text: "Redirect loop: " + LoopKindText(l.Kind)}}
	if l.Cause != "" {
		fl = append(fl, Flag{Level: "warn", Text: "Likely cause: " + l.Cause})
	}
	last.Detect.Flags = append(fl, last.Detect.Flags...)
}

// noteSelfRedirect flags a single (not followed) redirect whose Location
// resolves to the request URL itself — following it would loop forever.
func noteSelfRedirect(res *RequestResult, cur *url.URL) {
	hop := &res.Hops[len(res.Hops)-1]
	if !redirectStatus(hop.Status) || hop.Location == "" {
		return
	}
	next, err := cur.Parse(hop.Location)
	if err != nil || normURL(next) != normURL(cur) {
		return
	}
	l := classifyLoop(res.Hops[len(res.Hops)-1:], false)
	res.RedirectLoop = l
	lvl, text := "warn", "Likely redirect loop: Location points back to this URL"
	if l.SetsCookie && !l.Cloudflare {
		lvl, text = "info", "Redirects to itself while setting a cookie"
	}
	fl := []Flag{{Level: lvl, Text: text}}
	if l.Cause != "" {
		fl = append(fl, Flag{Level: "warn", Text: "Likely cause: " + l.Cause})
	}
	hop.Detect.Flags = append(fl, hop.Detect.Flags...)
}
