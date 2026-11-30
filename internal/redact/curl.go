package redact

import (
	"regexp"
	"sort"
	"strings"
)

func looksLikeCurl(s string) bool {
	t := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(t, "curl ") || strings.HasPrefix(t, "curl.exe ")
}

// token is one shell word: its byte span in the command and unquoted value.
type token struct {
	start, end int
	val        string
}

// tokens splits a bash / PowerShell / cmd style command line into words,
// skipping line continuations (\, ` or ^ before a newline). It reports false
// on an unterminated quote.
func tokens(s string) ([]token, bool) {
	var out []token
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
	i := 0
	for i < len(s) {
		c := s[i]
		if space(c) {
			i++
			continue
		}
		if (c == '\\' || c == '`' || c == '^') && i+1 < len(s) && (s[i+1] == '\n' || s[i+1] == '\r') {
			i += 2
			continue
		}
		start := i
		var b strings.Builder
		for i < len(s) && !space(s[i]) {
			switch s[i] {
			case '\'':
				j := strings.IndexByte(s[i+1:], '\'')
				if j < 0 {
					return nil, false
				}
				b.WriteString(s[i+1 : i+1+j])
				i += j + 2
			case '"':
				i++
				closed := false
				for i < len(s) {
					if s[i] == '\\' && i+1 < len(s) {
						b.WriteByte(s[i+1])
						i += 2
						continue
					}
					if s[i] == '"' {
						closed = true
						i++
						break
					}
					b.WriteByte(s[i])
					i++
				}
				if !closed {
					return nil, false
				}
			case '\\':
				if i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
				} else {
					i++
				}
			default:
				b.WriteByte(s[i])
				i++
			}
		}
		out = append(out, token{start, i, b.String()})
	}
	return out, true
}

// curlArg returns the redactor for the value of a curl option, or nil.
func curlArg(flag string) func(string) string {
	switch flag {
	case "-H", "--header", "--proxy-header":
		return func(v string) string {
			name, val, ok := strings.Cut(v, ":")
			if !ok || !SensitiveHeader(name) {
				return v
			}
			return name + ": " + HeaderValue(name, strings.TrimSpace(val))
		}
	case "-b", "--cookie":
		return func(v string) string {
			if !strings.Contains(v, "=") {
				return v // a cookie file name
			}
			return Cookie(v)
		}
	case "-u", "--user", "-U", "--proxy-user":
		return func(v string) string {
			if user, pass, ok := strings.Cut(v, ":"); ok && pass != "" && pass != Mask {
				return user + ":" + Mask
			}
			return v
		}
	case "--oauth2-bearer":
		return func(v string) string { return Mask }
	case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "-F", "--form", "--form-string", "--json":
		return Body
	}
	return nil
}

// Curl redacts credentials in a curl command line (any of the bash,
// PowerShell or cmd forms Rayscope exports or imports). URLs in it are
// handled by Text.
func Curl(s string) string {
	toks, ok := tokens(s)
	if !ok {
		return curlFallback(s)
	}
	type rep struct {
		start, end int
		text       string
	}
	var reps []rep
	for i := 0; i+1 < len(toks); i++ {
		fn := curlArg(toks[i].val)
		if fn == nil {
			continue
		}
		v := toks[i+1]
		i++
		nv := fn(v.val)
		if nv == v.val {
			continue
		}
		reps = append(reps, rep{v.start, v.end, requote(s[v.start:v.end], nv)})
	}
	sort.Slice(reps, func(a, b int) bool { return reps[a].start > reps[b].start })
	for _, r := range reps {
		s = s[:r.start] + r.text + s[r.end:]
	}
	return s
}

// requote quotes nv the way the original word was quoted. Anything that
// would need escaping falls back to the bare mask.
func requote(orig, nv string) string {
	switch {
	case strings.HasPrefix(orig, "'"):
		if strings.Contains(nv, "'") {
			nv = Mask
		}
		return "'" + nv + "'"
	case strings.HasPrefix(orig, `"`):
		if strings.ContainsAny(nv, "\\`$") {
			nv = Mask
		}
		return `"` + strings.ReplaceAll(nv, `"`, `\"`) + `"`
	}
	if strings.ContainsAny(nv, " \t'\"\\`$&|;<>()") {
		if strings.Contains(nv, "'") {
			return Mask
		}
		return "'" + nv + "'"
	}
	return nv
}

var (
	curlHeaderRe = regexp.MustCompile(`(?i)((?:proxy-)?authorization|set-cookie|cookie|x-api-key|x-auth-key|x-auth-token|cf-access-client-secret|cf-access-jwt-assertion)(\s*:\s*)([^'"\r\n]+)`)
	curlFlagRe   = regexp.MustCompile(`(\s(?:-b|--cookie|-u|--user|--oauth2-bearer)\s+)('[^']*'|"[^"]*"|\S+)`)
)

// curlFallback is used when the command can't be split into words: it masks
// sensitive header values and credential options by pattern.
func curlFallback(s string) string {
	s = curlHeaderRe.ReplaceAllString(s, "${1}${2}"+Mask)
	return curlFlagRe.ReplaceAllString(s, "${1}"+Mask)
}
