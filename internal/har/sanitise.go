package har

// Sanitising. HAR files carry whatever the browser sent and received:
// session cookies, bearer tokens, API keys, signed URLs, form posts. Every
// value that can authenticate as the user is redacted here, before anything
// is stored, returned to the UI or handed to an agent. Names are kept so the
// shape of the request is still visible (e.g. that cf_clearance was sent).
//
// This is deliberately a small self-contained helper; a generic
// internal/redact package may replace it later.

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// Redacted replaces a secret value. It is URL-safe so a sanitised URL still
// parses.
const Redacted = "REDACTED"

// sensitiveHeaderExact are header names whose value is always a credential.
var sensitiveHeaderExact = map[string]bool{
	"cookie": true, "set-cookie": true, "set-cookie2": true,
	"authorization": true, "proxy-authorization": true,
	"x-api-key": true,
}

// sensitiveHeaderPrefixes are header-name prefixes that carry credentials.
var sensitiveHeaderPrefixes = []string{"x-auth-", "cf-access-"}

// sensitiveHeaderWords flag any header name containing them.
var sensitiveHeaderWords = []string{"token", "secret", "key", "auth", "session", "password", "passwd", "credential", "signature"}

// safeHeaders contain a sensitive word but carry no secret (":authority" is
// the HTTP/2 host; the *-authenticate headers are challenges, not answers).
var safeHeaders = map[string]bool{
	":authority": true, "www-authenticate": true, "proxy-authenticate": true,
}

// urlHeaders carry a URL whose query string may hold secrets.
var urlHeaders = map[string]bool{
	"referer": true, "location": true, "content-location": true, "origin": true,
	":path": true, "x-original-url": true, "x-rewrite-url": true,
}

// SensitiveHeader reports whether a header's value must be redacted.
func SensitiveHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if safeHeaders[n] {
		return false
	}
	if sensitiveHeaderExact[n] {
		return true
	}
	for _, p := range sensitiveHeaderPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	for _, w := range sensitiveHeaderWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// authSchemes are kept in front of a redacted Authorization value: knowing it
// was Basic or Bearer helps debugging and reveals nothing.
var authSchemes = map[string]bool{
	"basic": true, "bearer": true, "digest": true, "negotiate": true, "ntlm": true,
	"token": true, "dpop": true, "hoba": true, "mutual": true, "aws4-hmac-sha256": true,
}

// SanitiseHeader returns the value to keep for one header.
func SanitiseHeader(name, value string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case n == "cookie":
		return redactCookiePairs(value, "; ")
	case n == "set-cookie" || n == "set-cookie2":
		return redactSetCookie(value)
	case n == "authorization" || n == "proxy-authorization":
		if value == "" {
			return ""
		}
		if scheme, _, ok := strings.Cut(strings.TrimSpace(value), " "); ok && authSchemes[strings.ToLower(scheme)] {
			return scheme + " " + Redacted
		}
		return Redacted
	case SensitiveHeader(n):
		if value == "" {
			return ""
		}
		return Redacted
	case n == ":path":
		return redactPathQuery(value)
	case urlHeaders[n]:
		return RedactURL(value)
	}
	return value
}

// redactCookiePairs keeps cookie names: "a=1; b=2" -> "a=REDACTED; b=REDACTED".
func redactCookiePairs(v, sep string) string {
	var out []string
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		out = append(out, strings.TrimSpace(name)+"="+Redacted)
	}
	return strings.Join(out, sep)
}

// redactSetCookie keeps only the cookie name; attributes are dropped. A
// header may hold several cookies separated by newlines (HAR joins them).
func redactSetCookie(v string) string {
	var out []string
	for _, line := range strings.Split(v, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		first, _, _ := strings.Cut(line, ";")
		name, _, _ := strings.Cut(first, "=")
		out = append(out, strings.TrimSpace(name)+"="+Redacted)
	}
	return strings.Join(out, "\n")
}

// sensitiveParamWords: a query parameter whose name (split into words on
// _-.[] and camelCase) contains one of these has its value redacted.
var sensitiveParamWords = map[string]bool{
	"token": true, "auth": true, "key": true, "apikey": true, "sig": true,
	"signature": true, "password": true, "passwd": true, "pwd": true, "pass": true, "secret": true,
	"code": true, "session": true, "sessionid": true, "sid": true, "jwt": true, "credential": true,
	"otp": true, "ticket": true, "assertion": true, "samlresponse": true, "nonce": true,
}

// SensitiveParam reports whether a query parameter's value must be redacted.
// token, access_token, auth, key, api_key, sig, signature, password, secret
// and code are all covered, plus camelCase and vendor variants such as
// accessToken, X-Amz-Signature or client_secret.
func SensitiveParam(name string) bool {
	for _, w := range nameWords(name) {
		if sensitiveParamWords[w] {
			return true
		}
	}
	return false
}

// nameWords splits "X-Amz-Signature", "access_token" or "apiKey" into
// lower-case words.
func nameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == '.' || r == '[' || r == ']' || r == ' ':
			flush()
		case unicode.IsUpper(r) && i > 0 && unicode.IsLower(rs[i-1]):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	// "apikey" style single words also count as a whole.
	if len(words) > 1 {
		words = append(words, strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(name)))
	}
	return words
}

// redactQuery redacts sensitive values in a raw query string (or a fragment
// shaped like one), keeping parameter order and names as written.
func redactQuery(raw string) string {
	if raw == "" {
		return raw
	}
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		name, _, hasVal := strings.Cut(p, "=")
		dn, err := url.QueryUnescape(name)
		if err != nil {
			dn = name
		}
		if SensitiveParam(dn) {
			if hasVal {
				parts[i] = name + "=" + Redacted
			}
		}
	}
	return strings.Join(parts, "&")
}

// RedactURL removes credentials from a URL: the password in user-info and
// the values of sensitive query (and fragment) parameters. Unparseable input
// is redacted textually.
func RedactURL(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme == "" && u.Host == "" && !strings.HasPrefix(raw, "/")) {
		return redactLoose(raw)
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), Redacted)
		} else if u.User.Username() != "" {
			u.User = url.User(Redacted)
		}
	}
	u.RawQuery = redactQuery(u.RawQuery)
	if u.Fragment != "" && strings.Contains(u.Fragment, "=") {
		u.RawFragment = redactQuery(u.EscapedFragment())
		u.Fragment, _ = url.PathUnescape(u.RawFragment)
	}
	return u.String()
}

// redactPathQuery sanitises an HTTP/2 :path ("/a?token=x").
func redactPathQuery(p string) string {
	path, q, ok := strings.Cut(p, "?")
	if !ok {
		return p
	}
	return path + "?" + redactQuery(q)
}

var reLooseParam = regexp.MustCompile(`([?&#;]|^)([A-Za-z0-9_.\-\[\]]+)=([^&#\s"'<>]*)`)

// redactLoose redacts name=value pairs in text that isn't a clean URL.
func redactLoose(s string) string {
	return reLooseParam.ReplaceAllStringFunc(s, func(m string) string {
		sub := reLooseParam.FindStringSubmatch(m)
		if SensitiveParam(sub[2]) {
			return sub[1] + sub[2] + "=" + Redacted
		}
		return m
	})
}

var (
	reURLInText    = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"'<>` + "`" + `]+`)
	reHeaderInText = regexp.MustCompile(`(?im)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-[a-z0-9-]+|cf-access-[a-z0-9-]+)\s*:\s*[^\r\n]+`)
	reBearerInText = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}`)
)

// ScrubText redacts secrets inside free text such as a history title, a
// summary or a note: URLs get RedactURL, "Header: value" lines for credential
// headers and bare "Bearer <token>" strings lose their values.
func ScrubText(s string) string {
	if s == "" {
		return s
	}
	s = reURLInText.ReplaceAllStringFunc(s, RedactURL)
	s = reHeaderInText.ReplaceAllStringFunc(s, func(m string) string {
		name, _, _ := strings.Cut(m, ":")
		return name + ": " + Redacted
	})
	s = reBearerInText.ReplaceAllStringFunc(s, func(m string) string {
		scheme, val := m, ""
		if i := strings.IndexAny(m, " \t"); i > 0 {
			scheme, val = m[:i], strings.TrimSpace(m[i:])
		}
		// Only token-shaped values (a digit or symbol, or mixed case like
		// base64): prose such as "basic authentication" stays.
		if !strings.ContainsAny(val, "0123456789._~+/=-") && strings.IndexFunc(val[1:], unicode.IsUpper) < 0 {
			return m
		}
		return scheme + " " + Redacted
	})
	return s
}

// IsRedacted reports whether a sanitised value had a secret removed.
func IsRedacted(v string) bool { return strings.Contains(v, Redacted) }
