// Package redact strips credentials from results before they are written to
// history. It works on the JSON form of any value, so every result type is
// covered without per-type code:
//
//   - header objects {name, value} (and compare diffs {name, a, b}) whose name
//     is sensitive (Authorization, Cookie, Set-Cookie, X-Api-Key, CF Access
//     credentials, anything named like a token/secret/key/password/session/auth)
//     get "[redacted]" values; cookie names and the auth scheme are kept;
//   - object keys that are themselves credential names (a header map such as
//     Logpull's RequestHeaders, "password", "token", …);
//   - curl command strings: -H/--header values for sensitive headers,
//     -b/--cookie, -u/--user, --oauth2-bearer and sensitive form/JSON fields
//     in --data*;
//   - sensitive URL query parameters (token, key, sig, code, …) and URL
//     userinfo passwords, in any string except response bodies;
//   - sensitive fields of request bodies (form-encoded or JSON).
//
// Response bodies and certificates are left alone: they are what is being
// inspected. Redaction is idempotent.
package redact

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// Mask replaces a redacted value.
const Mask = "[redacted]"

// JSON returns the JSON encoding of v with secrets redacted. v itself is not
// modified.
func JSON(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Bytes(b)
}

// Bytes redacts an encoded JSON document.
func Bytes(b []byte) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // keep numbers exactly as they were
	var x any
	if err := dec.Decode(&x); err != nil {
		return nil, err
	}
	return json.Marshal(walk(x, ""))
}

func walk(v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		object(t)
		return t
	case []any:
		for i := range t {
			t[i] = walk(t[i], key)
		}
		return t
	case string:
		return str(key, t)
	}
	return v
}

func object(m map[string]any) {
	// Header-shaped: {name, value} in header lists and key headers, and
	// {name, a, b} in compare diffs.
	if name, ok := m["name"].(string); ok && SensitiveHeader(name) {
		for _, k := range []string{"value", "a", "b"} {
			if s, ok := m[k].(string); ok {
				m[k] = HeaderValue(name, s)
			}
		}
	}
	// Suite checks: {desc: "header Set-Cookie contains …", actual: <values>}.
	if d, ok := m["desc"].(string); ok {
		if n := checkHeader(d); n != "" && SensitiveHeader(n) {
			if s, ok := m["actual"].(string); ok && s != "" {
				m["actual"] = Mask
			}
		}
	}
	// A request spec ({url, method, body} without a response status): its
	// body is what we sent, which may carry a password.
	_, hasURL := m["url"]
	_, hasStatus := m["status"]
	for k, val := range m {
		switch {
		case SensitiveKey(k):
			m[k] = maskAll(k, val)
		case k == "body" && hasURL && !hasStatus:
			if s, ok := val.(string); ok {
				m[k] = Body(s)
			}
		default:
			m[k] = walk(val, k)
		}
	}
}

// maskAll redacts every string under a sensitive key, whatever the nested
// keys are called (all of a cookie map's values are secrets).
func maskAll(key string, v any) any {
	switch t := v.(type) {
	case string:
		return force(key, t)
	case []any:
		for i := range t {
			t[i] = maskAll(key, t[i])
		}
		return t
	case map[string]any:
		for k, val := range t {
			t[k] = maskAll(k, val)
		}
		return t
	}
	return v
}

// checkHeader extracts the header name from a suite check description
// ("header X-Foo contains …"), or "".
func checkHeader(desc string) string {
	rest, ok := strings.CutPrefix(desc, "header ")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, " ")
	return name
}

func str(key, s string) string {
	lk := strings.ToLower(key)
	switch lk {
	case "body", "pem":
		return s // response content under inspection
	}
	if strings.Contains(lk, "curl") || looksLikeCurl(s) {
		s = Curl(s)
	}
	if lk == "query" || lk == "querystring" || lk == "clientrequestquery" {
		s = Query(s)
	}
	return Text(s)
}

// ---- names ----

var sensitiveHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "x-auth-key": true, "x-auth-token": true, "x-auth-email": true,
	"cf-access-client-id": true, "cf-access-client-secret": true, "cf-access-jwt-assertion": true,
	"x-amz-security-token": true, "x-csrf-token": true, "x-xsrf-token": true,
}

// Challenges and policy headers that merely contain a matching word.
var notSensitiveHeaders = map[string]bool{
	"www-authenticate": true, "proxy-authenticate": true, "authentication-info": true,
	"access-control-allow-credentials": true,
}

var sensitiveHeaderRe = regexp.MustCompile(`token|secret|api-?key|password|passwd|session|auth|jwt`)

// SensitiveHeader reports whether a header's value should not be persisted.
func SensitiveHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || notSensitiveHeaders[n] {
		return false
	}
	return sensitiveHeaders[n] || sensitiveHeaderRe.MatchString(n)
}

// sensitiveKeys are JSON object keys whose values are credentials, after
// lower-casing and removing "-" and "_".
var sensitiveKeys = map[string]bool{
	"authorization": true, "proxyauthorization": true, "cookie": true, "cookies": true, "setcookie": true,
	"password": true, "passwd": true, "secret": true, "clientsecret": true, "token": true,
	"accesstoken": true, "refreshtoken": true, "idtoken": true, "apikey": true, "apitoken": true,
	"xapikey": true, "xauthkey": true, "xauthtoken": true, "xauthemail": true, "sessionid": true,
	"cfaccessclientid": true, "cfaccessclientsecret": true, "cfaccessjwtassertion": true, "privatekey": true,
}

// SensitiveKey reports whether a JSON object key names a credential. It is
// an exact list so fields such as "author" or "keyExchange" are untouched.
func SensitiveKey(k string) bool {
	n := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(k))
	return sensitiveKeys[n]
}

var sensitiveParams = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true, "id_token": true, "auth": true,
	"auth_token": true, "authorization": true, "key": true, "api_key": true, "apikey": true, "api-key": true,
	"sig": true, "signature": true, "password": true, "passwd": true, "pwd": true, "pass": true,
	"secret": true, "client_secret": true, "code": true, "session": true, "sessionid": true,
	"session_id": true, "sid": true, "jwt": true, "x-amz-credential": true, "x-goog-credential": true,
}

// SensitiveParam reports whether a URL query or form parameter is a credential.
func SensitiveParam(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if u, err := url.QueryUnescape(n); err == nil {
		n = u
	}
	if sensitiveParams[n] {
		return true
	}
	for _, w := range []string{"token", "secret", "password", "passwd", "signature", "apikey", "api_key", "api-key"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// ---- values ----

// authSchemes are kept in front of a redacted Authorization value.
var authSchemes = map[string]bool{
	"basic": true, "bearer": true, "digest": true, "token": true, "negotiate": true, "ntlm": true,
	"hoba": true, "mutual": true, "dpop": true, "gnap": true, "privatetoken": true, "vapid": true,
	"aws4-hmac-sha256": true, "apikey": true, "scram-sha-1": true, "scram-sha-256": true,
}

// HeaderValue redacts the value of header name if it is sensitive. Several
// values joined by newlines are redacted one by one.
func HeaderValue(name, value string) string {
	if !SensitiveHeader(name) && !SensitiveKey(name) {
		return value
	}
	return force(name, value)
}

// force redacts value as a credential named name, line by line.
func force(name, value string) string {
	lines := strings.Split(value, "\n")
	for i, v := range lines {
		lines[i] = headerLine(strings.ToLower(strings.TrimSpace(name)), v)
	}
	return strings.Join(lines, "\n")
}

func headerLine(name, v string) string {
	if strings.TrimSpace(v) == "" {
		return v
	}
	switch name {
	case "cookie", "cookies":
		return Cookie(v)
	case "set-cookie", "setcookie":
		return SetCookie(v)
	case "authorization", "proxy-authorization":
		if scheme, rest, ok := strings.Cut(strings.TrimSpace(v), " "); ok && strings.TrimSpace(rest) != "" && authSchemes[strings.ToLower(scheme)] {
			return scheme + " " + Mask
		}
	}
	return Mask
}

// Cookie redacts a Cookie header ("a=1; b=2" -> "a=[redacted]; b=[redacted]").
func Cookie(v string) string {
	parts := strings.Split(v, ";")
	for i, p := range parts {
		lead := p[:len(p)-len(strings.TrimLeft(p, " "))]
		name, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		switch {
		case !ok && name != "":
			parts[i] = lead + Mask
		case ok && val != "":
			parts[i] = lead + name + "=" + Mask
		}
	}
	return strings.Join(parts, ";")
}

// SetCookie redacts a Set-Cookie value, keeping the cookie name and its
// attributes (Path, Domain, Secure, HttpOnly, SameSite, Expires …). A value
// without "=" is left alone: user agents ignore such a cookie, and it is how
// key headers list cookie names ("__cf_bm, cf_clearance").
func SetCookie(v string) string {
	first, attrs, hasAttrs := strings.Cut(v, ";")
	if name, val, ok := strings.Cut(first, "="); ok && strings.TrimSpace(val) != "" {
		first = name + "=" + Mask
	}
	if hasAttrs {
		return first + ";" + attrs
	}
	return first
}

// ---- URLs ----

var urlRe = regexp.MustCompile("(?i)\\b[a-z][a-z0-9+.-]*://[^\\s\"'<>`]+")

// Text redacts URLs embedded in free text (titles, summaries, errors, header
// values) and a bare "/path?query".
func Text(s string) string {
	if strings.Contains(s, "://") {
		return urlRe.ReplaceAllStringFunc(s, URL)
	}
	if strings.HasPrefix(s, "/") && strings.Contains(s, "?") && !strings.ContainsAny(s, " \t\r\n") {
		return URL(s)
	}
	return s
}

// URL redacts one URL (absolute or a path with a query): the userinfo
// password (or a bare userinfo, which is usually a token), and the values of
// sensitive query and fragment parameters.
func URL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		start := i + 3
		end := len(u)
		if j := strings.IndexAny(u[start:], "/?#"); j >= 0 {
			end = start + j
		}
		if at := strings.LastIndexByte(u[start:end], '@'); at >= 0 {
			ui := u[start : start+at]
			if user, pass, ok := strings.Cut(ui, ":"); ok {
				if pass != "" && pass != Mask {
					ui = user + ":" + Mask
				}
			} else if ui != "" && ui != Mask {
				ui = Mask
			}
			u = u[:start] + ui + u[start+at:]
		}
	}
	q := strings.IndexByte(u, '?')
	h := strings.IndexByte(u, '#')
	if q >= 0 && (h < 0 || q < h) {
		qEnd := len(u)
		if h > q {
			qEnd = h
		}
		u = u[:q+1] + params(u[q+1:qEnd], "&") + u[qEnd:]
		h = strings.IndexByte(u, '#')
	}
	if h >= 0 && strings.Contains(u[h+1:], "=") {
		u = u[:h+1] + params(u[h+1:], "&")
	}
	return u
}

// Query redacts a bare query string ("a=1&token=x", optionally with "?").
func Query(s string) string {
	if strings.ContainsAny(s, " \t\r\n") || !strings.Contains(s, "=") {
		return s
	}
	if rest, ok := strings.CutPrefix(s, "?"); ok {
		return "?" + params(rest, "&")
	}
	return params(s, "&")
}

func params(q, sep string) string {
	ps := strings.Split(q, sep)
	for i, p := range ps {
		name, val, ok := strings.Cut(p, "=")
		if ok && val != "" && val != Mask && SensitiveParam(name) {
			ps[i] = name + "=" + Mask
		}
	}
	return strings.Join(ps, sep)
}

// Body redacts sensitive fields of a request body: form-encoded parameters,
// or string values under credential keys in a JSON body. Other bodies are
// returned unchanged.
func Body(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return s
	}
	if t[0] == '{' || t[0] == '[' {
		dec := json.NewDecoder(strings.NewReader(t))
		dec.UseNumber()
		var x any
		if dec.Decode(&x) != nil {
			return s
		}
		if !maskJSONKeys(x) {
			return s
		}
		b, err := json.Marshal(x)
		if err != nil {
			return s
		}
		return string(b)
	}
	if strings.Contains(t, "=") && !strings.ContainsAny(t, " \t\r\n") {
		return params(s, "&")
	}
	return s
}

// maskJSONKeys masks values under credential-like keys (and sensitive
// parameter names such as "password") and reports whether anything changed.
func maskJSONKeys(x any) bool {
	changed := false
	switch t := x.(type) {
	case map[string]any:
		for k, v := range t {
			if s, ok := v.(string); ok && s != "" && s != Mask && (SensitiveKey(k) || SensitiveParam(k)) {
				t[k] = Mask
				changed = true
				continue
			}
			if maskJSONKeys(v) {
				changed = true
			}
		}
	case []any:
		for _, v := range t {
			if maskJSONKeys(v) {
				changed = true
			}
		}
	}
	return changed
}
