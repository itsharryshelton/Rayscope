package curlcmd

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// ExportOptions controls curl command generation.
type ExportOptions struct {
	Shell string `json:"shell,omitempty"` // bash (default) | powershell | cmd
	Style string `json:"style,omitempty"` // plain (default) | headers (-sS -D - -o null) | verbose (-sv -o null)
}

// Export renders a spec as an equivalent curl command.
func Export(spec probe.RequestSpec, opt ExportOptions) string {
	q := quoteBash
	bin := "curl"
	devnull := "/dev/null"
	cont := " \\\n  "
	switch opt.Shell {
	case "powershell":
		q, bin, devnull, cont = quotePS, "curl.exe", "NUL", " `\n  "
	case "cmd":
		q, bin, devnull, cont = quoteCmd, "curl.exe", "NUL", " ^\n  "
	}
	parts := []string{bin}
	switch opt.Style {
	case "headers":
		parts = append(parts, "-sS", "-D", "-", "-o", devnull)
	case "verbose":
		parts = append(parts, "-sv", "-o", devnull)
	}
	method := strings.ToUpper(spec.Method)
	switch {
	case method == "HEAD" && opt.Style == "":
		parts = append(parts, "-I")
	case method == "HEAD":
		parts = append(parts, "-X", "HEAD")
	case method != "" && method != "GET" && !(method == "POST" && spec.Body != ""):
		parts = append(parts, "-X", method)
	}
	for _, h := range spec.Headers {
		if strings.EqualFold(h.Name, "user-agent") {
			if h.Value == "" {
				parts = append(parts, "-H", q("User-Agent:"))
			} else if h.Value != probe.DefaultUserAgent {
				parts = append(parts, "-A", q(h.Value))
			}
			continue
		}
		if strings.EqualFold(h.Name, "accept") && h.Value == "*/*" {
			continue // curl default
		}
		if h.Value == "" {
			parts = append(parts, "-H", q(h.Name+";"))
		} else {
			parts = append(parts, "-H", q(h.Name+": "+h.Value))
		}
	}
	if spec.Body != "" {
		parts = append(parts, "--data-raw", q(spec.Body))
	}
	if spec.ResolveIP != "" {
		host, port := "", "443"
		if u, err := url.Parse(spec.URL); err == nil {
			host = u.Hostname()
			if u.Port() != "" {
				port = u.Port()
			} else if u.Scheme == "http" {
				port = "80"
			}
		}
		ip := spec.ResolveIP
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]"
		}
		parts = append(parts, "--resolve", q(host+":"+port+":"+ip))
	}
	if spec.SNI != "" {
		// curl has no SNI flag: SNI always follows the URL host.
		parts = append(parts, "# note: SNI override '"+spec.SNI+"' has no curl equivalent (curl sends the URL host as SNI)")
	}
	switch spec.HTTPVersion {
	case "1.1":
		parts = append(parts, "--http1.1")
	case "2":
		parts = append(parts, "--http2")
	case "3":
		parts = append(parts, "--http3-only")
	}
	if p := probe.NormalizeTLSProfile(spec.TLSProfile); p != "" {
		parts = append(parts, "# note: TLS profile '"+p+"' (browser ClientHello) has no curl equivalent — curl sends its own TLS fingerprint")
	}
	if spec.FollowRedirects {
		parts = append(parts, "-L")
	}
	if spec.Insecure {
		parts = append(parts, "-k")
	}
	if spec.TimeoutMs > 0 && spec.TimeoutMs != 20000 {
		parts = append(parts, "--max-time", trimFloat(float64(spec.TimeoutMs)/1000))
	}
	if spec.Proxy != "" {
		parts = append(parts, "-x", q(spec.Proxy))
	}
	if spec.ClientCert != "" {
		parts = append(parts, "--cert", q(spec.ClientCert))
	}
	if spec.ClientKey != "" {
		parts = append(parts, "--key", q(spec.ClientKey))
	}
	parts = append(parts, q(spec.URL))

	// Put comments on their own line at the end.
	var flags []string
	var comments []string
	for _, p := range parts {
		if strings.HasPrefix(p, "# ") {
			comments = append(comments, p)
		} else {
			flags = append(flags, p)
		}
	}
	out := joinWrapped(flags, cont)
	if len(comments) > 0 {
		out += "\n" + strings.Join(comments, "\n")
	}
	return out
}

func joinWrapped(parts []string, cont string) string {
	if len(strings.Join(parts, " ")) <= 110 {
		return strings.Join(parts, " ")
	}
	var b strings.Builder
	b.WriteString(parts[0])
	for i := 1; i < len(parts); i++ {
		p := parts[i]
		// keep flag and its value on one line
		if strings.HasPrefix(p, "-") && i+1 < len(parts) && !strings.HasPrefix(parts[i+1], "-") && i+1 != len(parts)-1 {
			b.WriteString(cont + p + " " + parts[i+1])
			i++
			continue
		}
		b.WriteString(cont + p)
	}
	return b.String()
}

func trimFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func quoteBash(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@,+%", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quotePS(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=,+%", r))
	}) < 0 {
		return s
	}
	// curl.exe receives arguments via the Windows command line; embedded
	// double quotes must be backslash-escaped for it.
	s = strings.ReplaceAll(s, `"`, `\"`)
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func quoteCmd(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=,+", r))
	}) < 0 {
		return s
	}
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "%", "%%")
	return `"` + s + `"`
}
