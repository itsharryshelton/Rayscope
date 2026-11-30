// Package curlcmd converts between curl command lines and probe.RequestSpec.
package curlcmd

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// ParseResult is a parsed curl command.
type ParseResult struct {
	Spec     probe.RequestSpec `json:"spec"`
	Warnings []string          `json:"warnings,omitempty"`
}

// Parse converts a curl command line (bash, cmd or PowerShell flavoured) into a spec.
func Parse(cmd string) (*ParseResult, error) {
	args, err := tokenize(cmd)
	if err != nil {
		return nil, err
	}
	if len(args) > 0 && (strings.EqualFold(args[0], "curl") || strings.EqualFold(args[0], "curl.exe")) {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("empty curl command")
	}

	res := &ParseResult{}
	s := &res.Spec
	warn := func(f string, a ...any) { res.Warnings = append(res.Warnings, fmt.Sprintf(f, a...)) }
	var data []string
	var resolve string
	head, get, compressed := false, false, false
	explicitMethod := ""

	// Expand combined short flags: -sSLk -> -s -S -L -k ; -XPOST -> -X POST
	needsArg := map[byte]bool{'X': true, 'H': true, 'd': true, 'A': true, 'e': true, 'b': true, 'u': true,
		'm': true, 'x': true, 'E': true, 'o': true, 'D': true, 'w': true, 'F': true, 'T': true, 'c': true, 'r': true, 'U': true, 'K': true, 'Y': true, 'y': true, 'z': true, 'C': true, 'Q': true, 't': true, 'P': true}
	var expanded []string
	for _, a := range args {
		if len(a) > 2 && a[0] == '-' && a[1] != '-' {
			rest := a[1:]
			for i := 0; i < len(rest); i++ {
				ch := rest[i]
				if needsArg[ch] {
					expanded = append(expanded, "-"+string(ch))
					if i+1 < len(rest) {
						expanded = append(expanded, rest[i+1:])
					}
					break
				}
				expanded = append(expanded, "-"+string(ch))
			}
			continue
		}
		expanded = append(expanded, a)
	}
	args = expanded

	next := func(i *int, flag string) (string, bool) {
		if *i+1 >= len(args) {
			warn("%s needs an argument", flag)
			return "", false
		}
		*i++
		return args[*i], true
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			if s.URL == "" {
				s.URL = a
			} else {
				warn("extra argument ignored: %s", a)
			}
			continue
		}
		switch a {
		case "-X", "--request":
			if v, ok := next(&i, a); ok {
				explicitMethod = strings.ToUpper(v)
			}
		case "-H", "--header":
			if v, ok := next(&i, a); ok {
				if strings.HasPrefix(v, "@") {
					warn("header file %s not supported", v)
					continue
				}
				name, val, found := strings.Cut(v, ":")
				if !found {
					// "Name;" sends an empty header in curl
					name = strings.TrimSuffix(v, ";")
				}
				s.Headers = append(s.Headers, probe.Header{Name: strings.TrimSpace(name), Value: strings.TrimSpace(val)})
			}
		case "-d", "--data", "--data-ascii", "--data-binary", "--data-raw":
			if v, ok := next(&i, a); ok {
				if strings.HasPrefix(v, "@") && a != "--data-raw" {
					warn("data from file %s not supported; sending literally", v)
				}
				if a == "-d" || a == "--data" || a == "--data-ascii" {
					v = strings.NewReplacer("\r", "", "\n", "").Replace(v)
				}
				data = append(data, v)
			}
		case "--data-urlencode":
			if v, ok := next(&i, a); ok {
				if name, val, found := strings.Cut(v, "="); found {
					data = append(data, name+"="+url.QueryEscape(val))
				} else {
					data = append(data, url.QueryEscape(v))
				}
			}
		case "--json":
			if v, ok := next(&i, a); ok {
				data = append(data, v)
				setDefaultHeader(s, "Content-Type", "application/json")
				setDefaultHeader(s, "Accept", "application/json")
			}
		case "-F", "--form", "--form-string":
			next(&i, a)
			warn("multipart form (%s) not supported", a)
		case "-A", "--user-agent":
			if v, ok := next(&i, a); ok {
				s.Headers = append(s.Headers, probe.Header{Name: "User-Agent", Value: v})
			}
		case "-e", "--referer":
			if v, ok := next(&i, a); ok {
				s.Headers = append(s.Headers, probe.Header{Name: "Referer", Value: strings.TrimSuffix(v, ";auto")})
			}
		case "-b", "--cookie":
			if v, ok := next(&i, a); ok {
				if strings.Contains(v, "=") {
					s.Headers = append(s.Headers, probe.Header{Name: "Cookie", Value: v})
				} else {
					warn("cookie jar file %s not supported", v)
				}
			}
		case "-u", "--user":
			if v, ok := next(&i, a); ok {
				s.Headers = append(s.Headers, probe.Header{Name: "Authorization", Value: "Basic " + base64.StdEncoding.EncodeToString([]byte(v))})
			}
		case "--oauth2-bearer":
			if v, ok := next(&i, a); ok {
				s.Headers = append(s.Headers, probe.Header{Name: "Authorization", Value: "Bearer " + v})
			}
		case "-I", "--head":
			head = true
		case "-G", "--get":
			get = true
		case "-k", "--insecure":
			s.Insecure = true
		case "-L", "--location", "--location-trusted":
			s.FollowRedirects = true
		case "--max-redirs":
			if v, ok := next(&i, a); ok {
				s.MaxRedirects, _ = strconv.Atoi(v)
			}
		case "-m", "--max-time":
			if v, ok := next(&i, a); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					s.TimeoutMs = int(f * 1000)
				}
			}
		case "--connect-timeout":
			next(&i, a)
		case "--resolve":
			if v, ok := next(&i, a); ok {
				resolve = v
			}
		case "--connect-to":
			if v, ok := next(&i, a); ok {
				parts := strings.Split(v, ":")
				if len(parts) >= 4 && parts[2] != "" {
					s.ResolveIP = strings.Trim(parts[2], "[]")
					warn("--connect-to mapped to resolve IP %s (port remap ignored)", s.ResolveIP)
				} else {
					warn("--connect-to %s not supported", v)
				}
			}
		case "--http1.0", "-0":
			s.HTTPVersion = "1.1"
			warn("HTTP/1.0 not supported; using HTTP/1.1")
		case "--http1.1":
			s.HTTPVersion = "1.1"
		case "--http2", "--http2-prior-knowledge":
			s.HTTPVersion = "2"
		case "--http3", "--http3-only":
			s.HTTPVersion = "3"
			if a == "--http3" {
				warn("--http3 runs as HTTP/3 only (no fallback to h2/h1.1)")
			}
		case "--compressed":
			compressed = true
		case "-x", "--proxy":
			if v, ok := next(&i, a); ok {
				if !strings.Contains(v, "://") {
					v = "http://" + v
				}
				s.Proxy = v
			}
		case "-E", "--cert":
			if v, ok := next(&i, a); ok {
				s.ClientCert = strings.SplitN(v, ":", 2)[0]
				if len(v) > 2 && v[1] == ':' { // Windows drive letter
					s.ClientCert = v
				}
			}
		case "--key":
			if v, ok := next(&i, a); ok {
				s.ClientKey = v
			}
		case "--url":
			if v, ok := next(&i, a); ok {
				s.URL = v
			}
		case "-o", "--output", "-D", "--dump-header", "-w", "--write-out", "-c", "--cookie-jar",
			"--cacert", "--capath", "--retry", "--retry-delay", "--retry-max-time", "-r", "--range",
			"--limit-rate", "--interface", "-K", "--config", "--trace", "--trace-ascii", "--stderr",
			"--ciphers", "--tls-max", "--tls13-ciphers", "--curves", "--pinnedpubkey", "--noproxy",
			"-U", "--proxy-user", "--cert-type", "--key-type", "--pass", "-Y", "-y", "-z", "-C", "-Q", "-t", "-P", "-T", "--upload-file":
			next(&i, a)
		case "-s", "--silent", "-S", "--show-error", "-v", "--verbose", "-i", "--include", "-f", "--fail",
			"--fail-with-body", "-#", "--progress-bar", "-N", "--no-buffer", "-n", "--netrc", "--path-as-is",
			"-4", "--ipv4", "-6", "--ipv6", "-1", "--tlsv1", "--tlsv1.0", "--tlsv1.1", "--tlsv1.2", "--tlsv1.3",
			"-2", "-3", "-q", "--disable", "-l", "--list-only", "-j", "--junk-session-cookies", "--raw",
			"--tr-encoding", "--no-keepalive", "--no-sessionid", "--ssl-no-revoke", "--ssl-revoke-best-effort",
			"-g", "--globoff", "-Z", "--parallel", "-O", "--remote-name", "-J", "--remote-header-name", "--no-progress-meter":
			// output/verbosity flags: no effect on the request
		default:
			warn("unsupported flag %s ignored", a)
		}
	}

	if s.URL == "" {
		return nil, fmt.Errorf("no URL found in curl command")
	}
	if resolve != "" {
		// host:port:addr[,addr]
		parts := strings.SplitN(resolve, ":", 3)
		if len(parts) == 3 {
			addr := strings.Split(parts[2], ",")[0]
			s.ResolveIP = strings.Trim(addr, "[]")
			if u, err := url.Parse(normaliseURL(s.URL)); err == nil && !strings.EqualFold(u.Hostname(), strings.TrimPrefix(parts[0], "+")) {
				warn("--resolve host %s differs from URL host %s; applied to URL host", parts[0], u.Hostname())
			}
		} else {
			warn("could not parse --resolve %s", resolve)
		}
	}
	body := strings.Join(data, "&")
	switch {
	case head:
		s.Method = "HEAD"
	case get && body != "":
		u, err := url.Parse(normaliseURL(s.URL))
		if err == nil {
			if u.RawQuery != "" {
				u.RawQuery += "&" + body
			} else {
				u.RawQuery = body
			}
			s.URL = u.String()
		}
		body = ""
		s.Method = "GET"
	case body != "":
		s.Method = "POST"
		s.Body = body
		setDefaultHeader(s, "Content-Type", "application/x-www-form-urlencoded")
	}
	if explicitMethod != "" {
		s.Method = explicitMethod
	}
	if s.Method == "" {
		s.Method = "GET"
	}
	if compressed {
		setDefaultHeader(s, "Accept-Encoding", "deflate, gzip, br, zstd")
	}
	if s.ClientCert != "" && net.ParseIP(s.ClientCert) != nil {
		s.ClientCert = ""
	}
	return res, nil
}

func normaliseURL(u string) string {
	if !strings.Contains(u, "://") {
		return "http://" + u
	}
	return u
}

func setDefaultHeader(s *probe.RequestSpec, name, value string) {
	for _, h := range s.Headers {
		if strings.EqualFold(h.Name, name) {
			return
		}
	}
	s.Headers = append(s.Headers, probe.Header{Name: name, Value: value})
}

// tokenize splits a shell-ish command line. Handles bash quoting (”, "", $”,
// backslash), cmd.exe caret escapes (Chrome "Copy as cURL (cmd)") and
// PowerShell backtick line continuations.
func tokenize(in string) ([]string, error) {
	in = strings.TrimSpace(in)
	// line continuations
	in = strings.NewReplacer("\\\r\n", " ", "\\\n", " ", "^\r\n", " ", "^\n", " ", "`\r\n", " ", "`\n", " ").Replace(in)
	cmdStyle := strings.Contains(in, `^"`)
	if cmdStyle {
		var b strings.Builder
		for i := 0; i < len(in); i++ {
			if in[i] == '^' && i+1 < len(in) {
				i++
			}
			b.WriteByte(in[i])
		}
		in = b.String()
		// cmd uses "" for a literal quote inside a quoted string.
	}
	var out []string
	var cur strings.Builder
	inTok := false
	i := 0
	for i < len(in) {
		c := in[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
			i++
		case c == '$' && i+1 < len(in) && in[i+1] == '\'':
			inTok = true
			j := i + 2
			for j < len(in) && in[j] != '\'' {
				if in[j] == '\\' && j+1 < len(in) {
					j++
					switch in[j] {
					case 'n':
						cur.WriteByte('\n')
					case 't':
						cur.WriteByte('\t')
					case 'r':
						cur.WriteByte('\r')
					case '\\', '\'', '"':
						cur.WriteByte(in[j])
					case 'x':
						if j+2 < len(in) {
							if n, err := strconv.ParseUint(in[j+1:j+3], 16, 8); err == nil {
								cur.WriteByte(byte(n))
								j += 2
							}
						}
					case 'u':
						if j+4 < len(in) {
							if n, err := strconv.ParseUint(in[j+1:j+5], 16, 32); err == nil {
								cur.WriteRune(rune(n))
								j += 4
							}
						}
					default:
						cur.WriteByte('\\')
						cur.WriteByte(in[j])
					}
				} else {
					cur.WriteByte(in[j])
				}
				j++
			}
			if j >= len(in) {
				return nil, fmt.Errorf("unterminated $'...' string")
			}
			i = j + 1
		case c == '\'':
			inTok = true
			j := strings.IndexByte(in[i+1:], '\'')
			if j < 0 {
				return nil, fmt.Errorf("unterminated single quote")
			}
			cur.WriteString(in[i+1 : i+1+j])
			i += j + 2
			// PowerShell '' escape inside single quotes
			for i < len(in) && in[i] == '\'' && i+1 < len(in) {
				k := strings.IndexByte(in[i+1:], '\'')
				if k < 0 {
					break
				}
				cur.WriteByte('\'')
				cur.WriteString(in[i+1 : i+1+k])
				i += k + 2
			}
		case c == '"':
			inTok = true
			j := i + 1
			for j < len(in) {
				if in[j] == '\\' && !cmdStyle && j+1 < len(in) && strings.IndexByte("\"\\$`\n", in[j+1]) >= 0 {
					cur.WriteByte(in[j+1])
					j += 2
					continue
				}
				if in[j] == '"' {
					if cmdStyle && j+1 < len(in) && in[j+1] == '"' {
						cur.WriteByte('"')
						j += 2
						continue
					}
					break
				}
				cur.WriteByte(in[j])
				j++
			}
			if j >= len(in) {
				return nil, fmt.Errorf("unterminated double quote")
			}
			i = j + 1
		case c == '\\' && !cmdStyle && i+1 < len(in):
			inTok = true
			cur.WriteByte(in[i+1])
			i += 2
		default:
			inTok = true
			cur.WriteByte(c)
			i++
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out, nil
}
