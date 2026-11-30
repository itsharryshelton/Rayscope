package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/curlcmd"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

func TestSensitiveHeader(t *testing.T) {
	yes := []string{"Authorization", "proxy-authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Auth-Key", "X-Auth-Token",
		"X-Auth-Email", "CF-Access-Client-Id", "CF-Access-Client-Secret", "Cf-Access-Jwt-Assertion", "X-Session-Id",
		"X-Client-Secret", "X-Password", "apikey", "X-CSRF-Token", "x-amz-security-token"}
	no := []string{"Accept", "Accept-Encoding", "Cache-Control", "Content-Type", "Server", "CF-Ray", "CF-Cache-Status",
		"WWW-Authenticate", "Proxy-Authenticate", "Access-Control-Allow-Credentials", "Access-Control-Allow-Headers",
		"Strict-Transport-Security", "Content-Security-Policy", "Location", "Vary", "User-Agent", "Sec-Fetch-Site", ""}
	for _, n := range yes {
		if !SensitiveHeader(n) {
			t.Errorf("%q should be sensitive", n)
		}
	}
	for _, n := range no {
		if SensitiveHeader(n) {
			t.Errorf("%q should not be sensitive", n)
		}
	}
}

func TestSensitiveKeyIsExact(t *testing.T) {
	for k, want := range map[string]bool{"password": true, "Cookies": true, "access_token": true, "X-Api-Key": true,
		"author": false, "Authority": false, "keyExchange": false, "key": false, "keepSecrets": false, "keyHeaders": false} {
		if got := SensitiveKey(k); got != want {
			t.Errorf("SensitiveKey(%q) = %v, want %v", k, got, want)
		}
	}
}

func TestHeaderValue(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"Authorization", "Bearer abc.def", "Bearer [redacted]"},
		{"Authorization", "Basic dXNlcjpwYXNz", "Basic [redacted]"},
		{"Authorization", "abc123", Mask},
		{"Authorization", "secret with space", Mask}, // unknown scheme: whole value
		{"Proxy-Authorization", "Digest username=\"u\", response=\"x\"", "Digest [redacted]"},
		{"Cookie", "a=1; b=2", "a=[redacted]; b=[redacted]"},
		{"Cookie", "a=; flag", "a=; [redacted]"},
		{"Set-Cookie", "__cf_bm=xyz; Path=/; HttpOnly; Secure", "__cf_bm=[redacted]; Path=/; HttpOnly; Secure"},
		{"Set-Cookie", "gone=; Max-Age=0", "gone=; Max-Age=0"},
		{"set-cookie", "__cf_bm, cf_clearance", "__cf_bm, cf_clearance"},         // key header: names only
		{"Set-Cookie", "a=1; Path=/\nb=2", "a=[redacted]; Path=/\nb=[redacted]"}, // compare joins values with \n
		{"X-Api-Key", "k-123", Mask},
		{"X-Api-Key", "", ""},
		{"Accept", "text/html", "text/html"},
		{"Cache-Control", "no-store", "no-store"},
	}
	for _, c := range cases {
		if got := HeaderValue(c.name, c.in); got != c.want {
			t.Errorf("HeaderValue(%s, %q) = %q, want %q", c.name, c.in, got, c.want)
		}
		if again := HeaderValue(c.name, c.want); again != c.want {
			t.Errorf("not idempotent for %s: %q -> %q", c.name, c.want, again)
		}
	}
}

func TestText(t *testing.T) {
	cases := []struct{ in, want string }{
		{"GET https://example.com/a?token=abc&x=1", "GET https://example.com/a?token=[redacted]&x=1"},
		{"https://example.com/?API_KEY=1&Signature=s&code=c&page=2", "https://example.com/?API_KEY=[redacted]&Signature=[redacted]&code=[redacted]&page=2"},
		{"https://example.com/?x-amz-security-token=t&X-Amz-Credential=c", "https://example.com/?x-amz-security-token=[redacted]&X-Amz-Credential=[redacted]"},
		{"https://user:pw@example.com/p", "https://user:[redacted]@example.com/p"},
		{"https://ghp_tok@github.com/x", "https://[redacted]@github.com/x"},
		{"http://user:pw@proxy:8080", "http://user:[redacted]@proxy:8080"},
		{"https://app.example/cb#access_token=t&state=s", "https://app.example/cb#access_token=[redacted]&state=s"},
		{`Get "https://example.com/?sig=abc": dial tcp: refused`, `Get "https://example.com/?sig=[redacted]": dial tcp: refused`},
		{"/login/callback?code=abc&state=xyz", "/login/callback?code=[redacted]&state=xyz"},
		{"https://example.com/search?q=token&monkey=1&keyword=k", "https://example.com/search?q=token&monkey=1&keyword=k"},
		{"https://example.com/?token=", "https://example.com/?token="},
		{"200 · Cloudflare LHR · 35ms", "200 · Cloudflare LHR · 35ms"},
		{"user@example.com said hi", "user@example.com said hi"},
	}
	for _, c := range cases {
		if got := Text(c.in); got != c.want {
			t.Errorf("Text(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
		if again := Text(c.want); again != c.want {
			t.Errorf("not idempotent: %q -> %q", c.want, again)
		}
	}
}

func TestBody(t *testing.T) {
	cases := []struct{ in, want string }{
		{"user=a&password=hunter2", "user=a&password=[redacted]"},
		{`{"user":"a","password":"hunter2","n":1}`, `{"n":1,"password":"[redacted]","user":"a"}`},
		{`{"auth":{"client_secret":"s"}}`, `{"auth":{"client_secret":"[redacted]"}}`},
		{`{"user":"a"}`, `{"user":"a"}`}, // nothing to hide: byte-identical
		{"hello world", "hello world"},
		{"", ""},
	}
	for _, c := range cases {
		if got := Body(c.in); got != c.want {
			t.Errorf("Body(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func secretSpec() probe.RequestSpec {
	return probe.RequestSpec{
		Method: "POST",
		URL:    "https://example.com/api?token=urlsecret&page=2",
		Headers: []probe.Header{
			{Name: "Authorization", Value: "Bearer authsecret"},
			{Name: "Cookie", Value: "sid=cookiesecret; theme=dark"},
			{Name: "X-Api-Key", Value: "apikeysecret"},
			{Name: "Accept", Value: "text/html"},
		},
		Body:  "user=bob&password=bodysecret",
		Proxy: "http://px:proxysecret@127.0.0.1:8080",
	}
}

var secrets = []string{"urlsecret", "authsecret", "cookiesecret", "apikeysecret", "bodysecret", "proxysecret"}

func TestCurlExports(t *testing.T) {
	for _, shell := range []string{"", "powershell", "cmd"} {
		for _, style := range []string{"", "verbose"} {
			in := curlcmd.Export(secretSpec(), curlcmd.ExportOptions{Shell: shell, Style: style})
			got := Text(Curl(in))
			for _, s := range secrets {
				if strings.Contains(got, s) {
					t.Errorf("shell %q: %q leaked in\n%s", shell, s, got)
				}
			}
			for _, keep := range []string{"Authorization: Bearer [redacted]", "sid=[redacted]", "theme=[redacted]", "X-Api-Key: [redacted]", "text/html", "page=2", "user=bob"} {
				if !strings.Contains(got, keep) {
					t.Errorf("shell %q: want %q in\n%s", shell, keep, got)
				}
			}
			if again := Text(Curl(got)); again != got {
				t.Errorf("shell %q not idempotent:\n%s\n%s", shell, got, again)
			}
		}
	}
	// The bash form still parses, with the header names intact.
	p, err := curlcmd.Parse(Text(Curl(curlcmd.Export(secretSpec(), curlcmd.ExportOptions{}))))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Spec.Headers) < 3 || p.Spec.Headers[0].Name != "Authorization" {
		t.Errorf("parsed headers = %+v", p.Spec.Headers)
	}
}

func TestCurlHandwritten(t *testing.T) {
	cases := []struct{ in, want string }{
		{"curl -u admin:pw https://x", "curl -u admin:[redacted] https://x"},
		{"curl --user 'admin:p w' https://x", "curl --user 'admin:[redacted]' https://x"},
		{"curl -b 'a=1; b=2' https://x", "curl -b 'a=[redacted]; b=[redacted]' https://x"},
		{"curl -b cookies.txt https://x", "curl -b cookies.txt https://x"},
		{"curl --oauth2-bearer tok https://x", "curl --oauth2-bearer [redacted] https://x"},
		{`curl -H "Authorization: Bearer t" https://x`, `curl -H "Authorization: Bearer [redacted]" https://x`},
		{"curl -H 'Accept: */*' https://x", "curl -H 'Accept: */*' https://x"},
		{`curl -H 'Authorization: Bearer t https://x`, `curl -H 'Authorization: [redacted]`}, // unbalanced: pattern fallback
	}
	for _, c := range cases {
		if got := Curl(c.in); got != c.want {
			t.Errorf("Curl(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

// TestRequestResultShapes covers request/response headers, key headers, the
// exported curl, the spec body and URLs, and that the live result is untouched.
func TestRequestResultShapes(t *testing.T) {
	spec := secretSpec()
	res := &probe.RequestResult{Spec: spec, Curl: curlcmd.Export(spec, curlcmd.ExportOptions{}),
		Error: `Get "https://example.com/next?access_token=errsecret": EOF`,
		Hops: []probe.Hop{{
			URL: spec.URL, Method: "POST", Status: 302, RequestHeaders: spec.Headers,
			Headers: []probe.Header{
				{Name: "Set-Cookie", Value: "__cf_bm=setcookiesecret; Path=/; HttpOnly"},
				{Name: "Location", Value: "https://example.com/cb?code=locsecret&state=ok"},
				{Name: "Cache-Control", Value: "private, max-age=0"},
				{Name: "WWW-Authenticate", Value: `Bearer realm="api"`},
			},
			Location: "https://example.com/cb?code=locsecret&state=ok",
			Body:     `{"echo":"token=bodystays"}`,
			Detect:   probe.Detection{KeyHeaders: []probe.KeyHeader{{Name: "set-cookie", Value: "__cf_bm=setcookiesecret", Category: "security"}}},
		}},
	}
	before, _ := json.Marshal(res)
	out, err := JSON(res)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(res)
	if string(before) != string(after) {
		t.Fatal("JSON modified the live result")
	}
	s := string(out)
	for _, sec := range append(secrets, "errsecret", "setcookiesecret", "locsecret") {
		if strings.Contains(s, sec) {
			t.Errorf("%q leaked into %s", sec, s)
		}
	}
	var back probe.RequestResult
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal("redacted JSON no longer decodes:", err)
	}
	h := back.Hops[0]
	want := map[string]string{"Cache-Control": "private, max-age=0", "WWW-Authenticate": `Bearer realm="api"`,
		"Set-Cookie": "__cf_bm=[redacted]; Path=/; HttpOnly", "Location": "https://example.com/cb?code=[redacted]&state=ok"}
	for _, x := range h.Headers {
		if w, ok := want[x.Name]; ok && x.Value != w {
			t.Errorf("%s = %q, want %q", x.Name, x.Value, w)
		}
	}
	if h.Body != `{"echo":"token=bodystays"}` {
		t.Errorf("response body changed: %q", h.Body)
	}
	if back.Spec.Headers[3].Value != "text/html" || back.Spec.Body != "user=bob&password=[redacted]" {
		t.Errorf("spec = %+v", back.Spec)
	}
	if again, _ := Bytes(out); string(again) != string(out) {
		t.Errorf("not idempotent:\n%s\n%s", out, again)
	}
}

func TestOtherShapes(t *testing.T) {
	matrix := &probe.MatrixResult{Rows: []probe.MatrixRow{{Label: "curl", Status: 200, Headers: []probe.Header{{Name: "set-cookie", Value: "s=matrixsecret"}, {Name: "server", Value: "cloudflare"}}}}}
	cmp := &probe.CompareResult{Headers: []probe.HeaderDiff{{Name: "set-cookie", A: "s=diffsecretA", B: "s=diffsecretB", State: "diff"}, {Name: "server", A: "cloudflare", B: "nginx", State: "diff"}}}
	run := &suite.Run{Results: []suite.TestResult{{Name: "t", Checks: []suite.Check{
		{Desc: `header Set-Cookie contains "s="`, Pass: true, Actual: "s=checksecret"},
		{Desc: "status in [200]", Pass: true, Actual: "200"}}}}}
	logs := map[string]any{"RayID": "8f1a", "ClientRequestURI": "/a?token=urisecret", "ClientRequestQuery": "x=1&sig=querysecret",
		"RequestHeaders": map[string]any{"authorization": "Bearer mapsecret", "accept": "*/*"},
		"Cookies":        map[string]any{"theme": "cookiemapsecret"}, "EdgeResponseBytes": json.Number("12345678901234567890")}
	for name, c := range map[string]struct {
		v      any
		leaks  []string
		keeps  []string
		decode func([]byte) error
	}{
		"matrix":  {matrix, []string{"matrixsecret"}, []string{"cloudflare", "s=[redacted]"}, func(b []byte) error { return json.Unmarshal(b, &probe.MatrixResult{}) }},
		"compare": {cmp, []string{"diffsecretA", "diffsecretB"}, []string{"nginx"}, func(b []byte) error { return json.Unmarshal(b, &probe.CompareResult{}) }},
		"suite":   {run, []string{"checksecret"}, []string{`"200"`}, func(b []byte) error { return json.Unmarshal(b, &suite.Run{}) }},
		"logs": {logs, []string{"urisecret", "querysecret", "mapsecret", "cookiemapsecret"},
			[]string{`"*/*"`, "12345678901234567890", "x=1"}, func(b []byte) error { var m map[string]any; return json.Unmarshal(b, &m) }},
	} {
		out, err := JSON(c.v)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, l := range c.leaks {
			if strings.Contains(string(out), l) {
				t.Errorf("%s: %q leaked: %s", name, l, out)
			}
		}
		for _, k := range c.keeps {
			if !strings.Contains(string(out), k) {
				t.Errorf("%s: want %s in %s", name, k, out)
			}
		}
		if err := c.decode(out); err != nil {
			t.Errorf("%s: does not decode: %v", name, err)
		}
		if again, _ := Bytes(out); string(again) != string(out) {
			t.Errorf("%s: not idempotent", name)
		}
	}
}
