package curlcmd

import (
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

func header(s probe.RequestSpec, name string) (string, bool) {
	for _, h := range s.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value, true
		}
	}
	return "", false
}

func TestParseBasic(t *testing.T) {
	r, err := Parse(`curl -sSLk -XPOST https://example.com/api -H 'X-Test: a b' -d 'x=1' --resolve example.com:443:203.0.113.5 --http1.1 -m 5`)
	if err != nil {
		t.Fatal(err)
	}
	s := r.Spec
	if s.Method != "POST" || s.URL != "https://example.com/api" || s.Body != "x=1" {
		t.Fatalf("bad spec: %+v", s)
	}
	if !s.FollowRedirects || !s.Insecure || s.HTTPVersion != "1.1" || s.TimeoutMs != 5000 || s.ResolveIP != "203.0.113.5" {
		t.Fatalf("bad flags: %+v", s)
	}
	if v, _ := header(s, "X-Test"); v != "a b" {
		t.Fatalf("header: %q", v)
	}
	if len(r.Warnings) != 0 {
		t.Fatalf("warnings: %v", r.Warnings)
	}
}

func TestParseChromeBash(t *testing.T) {
	cmd := "curl 'https://www.example.com/' \\\n  -H 'accept: text/html' \\\n  -H $'cookie: a=1; b=\\'2\\'' \\\n  -b 'session=abc' \\\n  --compressed"
	r, err := Parse(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := header(r.Spec, "cookie"); v != "a=1; b='2'" {
		t.Fatalf("cookie: %q", v)
	}
	if _, ok := header(r.Spec, "Accept-Encoding"); !ok {
		t.Fatal("expected Accept-Encoding from --compressed")
	}
	if r.Spec.Method != "GET" {
		t.Fatalf("method %s", r.Spec.Method)
	}
}

func TestParseChromeCmd(t *testing.T) {
	cmd := "curl ^\"https://www.example.com/?q=1^&b=2^\" ^\n  -H ^\"accept: */*^\" ^\n  -H ^\"x-json: ^{^\\^\"a^\\^\":1^}^\""
	r, err := Parse(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if r.Spec.URL != "https://www.example.com/?q=1&b=2" {
		t.Fatalf("url: %q", r.Spec.URL)
	}
	if v, _ := header(r.Spec, "accept"); v != "*/*" {
		t.Fatalf("accept: %q", v)
	}
}

func TestParseHeadAndUser(t *testing.T) {
	r, err := Parse(`curl -I -u user:pass -A "Mozilla/5.0" example.com`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Spec.Method != "HEAD" {
		t.Fatalf("method %s", r.Spec.Method)
	}
	if v, _ := header(r.Spec, "Authorization"); v != "Basic dXNlcjpwYXNz" {
		t.Fatalf("auth %q", v)
	}
	if v, _ := header(r.Spec, "User-Agent"); v != "Mozilla/5.0" {
		t.Fatalf("ua %q", v)
	}
}

func TestRoundTrip(t *testing.T) {
	spec := probe.RequestSpec{Method: "PUT", URL: "https://example.com/a?b=c", Body: `{"it's":"x"}`,
		Headers:   []probe.Header{{Name: "Content-Type", Value: "application/json"}, {Name: "User-Agent", Value: ""}},
		ResolveIP: "2001:db8::1", HTTPVersion: "2", Insecure: true, FollowRedirects: true}
	for _, shell := range []string{"bash", "powershell"} {
		out := Export(spec, ExportOptions{Shell: shell})
		if shell == "powershell" {
			continue // tokenizer targets bash/cmd + PS single quotes; PS \" escaping is for curl.exe
		}
		r, err := Parse(out)
		if err != nil {
			t.Fatalf("%s: %v\n%s", shell, err, out)
		}
		g := r.Spec
		if g.Method != "PUT" || g.URL != spec.URL || g.Body != spec.Body || g.ResolveIP != "2001:db8::1" || g.HTTPVersion != "2" || !g.Insecure || !g.FollowRedirects {
			t.Fatalf("%s round trip mismatch:\n%s\n%+v", shell, out, g)
		}
		if v, ok := header(g, "User-Agent"); !ok || v != "" {
			t.Fatalf("empty UA lost: %q %v", v, ok)
		}
	}
}

func TestHTTP3Flags(t *testing.T) {
	cases := []struct {
		cmd      string
		version  string
		warnings int
	}{
		{"curl --http3-only https://cloudflare-quic.com/", "3", 0},
		{"curl --http3 https://cloudflare-quic.com/", "3", 1}, // no h2/h1.1 fallback: warned
		{"curl --http2 https://example.com/", "2", 0},
	}
	for _, c := range cases {
		r, err := Parse(c.cmd)
		if err != nil {
			t.Fatal(err)
		}
		if r.Spec.HTTPVersion != c.version || len(r.Warnings) != c.warnings {
			t.Errorf("%s: version %q warnings %v", c.cmd, r.Spec.HTTPVersion, r.Warnings)
		}
	}
	out := Export(probe.Normalize(probe.RequestSpec{URL: "https://cloudflare-quic.com/", HTTPVersion: "h3"}), ExportOptions{})
	if !strings.Contains(out, "--http3-only") {
		t.Errorf("export: %s", out)
	}
	if r, err := Parse(out); err != nil || r.Spec.HTTPVersion != "3" {
		t.Errorf("round trip: %v %+v", err, r)
	}
	out = Export(probe.Normalize(probe.RequestSpec{URL: "https://example.com/", TLSProfile: "Chrome"}), ExportOptions{})
	if !strings.Contains(out, "\n# note: TLS profile 'chrome'") {
		t.Errorf("TLS profile note missing: %s", out)
	}
}
