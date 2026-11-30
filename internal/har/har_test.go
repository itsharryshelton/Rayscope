package har

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func loadFixture(t *testing.T) *Result {
	t.Helper()
	b, err := os.ReadFile("testdata/secrets.har")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(b, `C:\Users\me\Downloads\secrets.har`, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestNoSecretsSurvive is the core guarantee: every value in the fixture
// that contains "SECRET" is a credential, a body or a cookie, and none of
// them may appear anywhere in the result.
func TestNoSecretsSurvive(t *testing.T) {
	r := loadFixture(t)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if strings.Contains(out, "SECRET") {
		i := strings.Index(out, "SECRET")
		t.Fatalf("secret survived import: …%s…", out[max(0, i-80):min(len(out), i+40)])
	}
	for _, s := range []string{"eyJ", "PGh0bWw", "alice", "_initiator", "_securityDetails", "callFrames", "queryString"} {
		if strings.Contains(out, s) {
			t.Errorf("result contains %q", s)
		}
	}
}

func TestParseKeepsShapeAndNames(t *testing.T) {
	r := loadFixture(t)
	if r.Name != "secrets.har" || r.Creator != "WebInspector 537.36" || len(r.Entries) != 5 || r.TotalInFile != 5 {
		t.Fatalf("meta: name=%q creator=%q entries=%d", r.Name, r.Creator, len(r.Entries))
	}
	e := r.Entries[0]
	want := map[string]string{
		":authority":              "www.example.com",
		":path":                   "/?token=REDACTED&page=2",
		"accept":                  "text/html,application/xhtml+xml",
		"cache-control":           "no-cache",
		"authorization":           "Bearer REDACTED",
		"proxy-authorization":     "Basic REDACTED",
		"cookie":                  "session=REDACTED; cf_clearance=REDACTED",
		"x-api-key":               "REDACTED",
		"x-auth-email":            "REDACTED",
		"cf-access-client-secret": "REDACTED",
		"x-csrf-token":            "REDACTED",
		"x-session-id":            "REDACTED",
		"x-client-password":       "REDACTED",
		"referer":                 "https://www.example.com/login?code=REDACTED&next=%2F",
	}
	got := map[string]string{}
	for _, h := range e.RequestHeaders {
		got[h.Name] = h.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("request header %s = %q, want %q", k, got[k], v)
		}
	}
	if e.URL != "https://www.example.com/?token=REDACTED&page=2&access_token=REDACTED" {
		t.Errorf("url %q", e.URL)
	}
	if v := header(e.ResponseHeaders, "set-cookie"); v != "__cf_bm=REDACTED\nsid=REDACTED" {
		t.Errorf("set-cookie %q", v)
	}
	if v := header(e.ResponseHeaders, "location"); v != "https://www.example.com/next?signature=REDACTED&x=1" {
		t.Errorf("location %q", v)
	}
	if e.CDN != "Cloudflare" || e.RayID != "8f1a2b3c4d5e6f70-LHR" || e.Colo != "LHR" || e.CacheStatus != "HIT" || !e.ServerIsCF {
		t.Errorf("detection: %+v", e)
	}
	if e.Title != "" {
		t.Errorf("title of a 200 page must not be kept: %q", e.Title)
	}
	if e.Timings.Wait != 100.3 || e.Timings.DNS != 0 || e.Timings.Total != 120.5 {
		t.Errorf("timings %+v", e.Timings)
	}
	if !e.Redacted {
		t.Error("entry 1 should be marked redacted")
	}
	if r.Pages[0].Title != "https://www.example.com/?token=REDACTED" {
		t.Errorf("page title %q", r.Pages[0].Title)
	}
}

func TestParseDetection(t *testing.T) {
	r := loadFixture(t)
	post := r.ByIndex(2)
	if post.PostData == nil || post.PostData.MimeType != "application/x-www-form-urlencoded" || post.PostData.Size == 0 {
		t.Errorf("postData %+v", post.PostData)
	}
	if post.Block == nil || !post.Block.Blocked || post.Mitigated != "challenge" || post.Title != "Just a moment..." {
		t.Errorf("challenge: block=%+v mitigated=%q title=%q", post.Block, post.Mitigated, post.Title)
	}
	if post.ServerIP != "2606:4700::6810:84e5" || !post.ServerIsCF {
		t.Errorf("server ip %q cf=%v", post.ServerIP, post.ServerIsCF)
	}
	o := r.ByIndex(3)
	if o.Title != "www.example.com | 522: Connection timed out" || !o.Slow || !IsOriginError(*o) {
		t.Errorf("522: title=%q slow=%v block=%+v", o.Title, o.Slow, o.Block)
	}
	if o.URL != "https://www.example.com/app.js?sig=REDACTED&X-Amz-Signature=REDACTED&apiKey=REDACTED&v=3" {
		t.Errorf("signed url %q", o.URL)
	}
	failed := r.ByIndex(4)
	if failed.Status != 0 || failed.Error != "net::ERR_CONNECTION_REFUSED" || failed.ServerIsCF || failed.URL != "https://admin:REDACTED@origin.example.net/admin" {
		t.Errorf("failed entry %+v", failed)
	}
	if r.ByIndex(5).Status != 200 || r.ByIndex(5).URL != "https://www.example.com/api/me#access_token=REDACTED&state=abc" {
		t.Errorf("string status / fragment: %+v", r.ByIndex(5))
	}

	s := r.Summary
	check := func(name string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("blocked", s.Blocked, []int{2})
	check("challenged", s.Challenged, 1)
	check("originErrors", s.OriginErrors, []int{3})
	check("errors", s.Errors, []int{4})
	check("slow", s.Slow, []int{3})
	check("byStatus", s.ByStatus, map[string]int{"200": 2, "403": 1, "522": 1, "0": 1})
	check("cloudflareIps", s.CloudflareIPs, 4)
	check("rays", s.Rays, []RayRef{
		{RayID: "8f1a2b3c4d5e6f70-LHR", Colo: "LHR", Entries: []int{1, 5}},
		{RayID: "8f1a2b3c4d5e6f71-LHR", Colo: "LHR", Entries: []int{2}},
		{RayID: "8f1a2b3c4d5e6f72-AMS", Colo: "AMS", Entries: []int{3}},
	})
	if s.Hosts[0].Host != "www.example.com" || s.Hosts[0].Requests != 3 || !s.Hosts[0].Cloudflare {
		t.Errorf("hosts %+v", s.Hosts)
	}
	if r.PrimaryHost() != "www.example.com" {
		t.Errorf("primary host %q", r.PrimaryHost())
	}
	red := r.Redactions
	if red.PostData != 1 || red.Cookies != 1 || red.Bodies != 4 || red.Headers < 15 || red.URLs != 4 {
		t.Errorf("redactions %+v", red)
	}
	if r.StartedAt == nil || r.DurationMs != 4030 {
		t.Errorf("duration %v", r.DurationMs)
	}
}

func TestReplaySpecDropsRedacted(t *testing.T) {
	r := loadFixture(t)
	s := ReplaySpec(*r.ByIndex(1))
	if s.URL != "https://www.example.com/?page=2" || s.Method != "GET" || s.HTTPVersion != "2" || s.Body != "" {
		t.Fatalf("spec %+v", s)
	}
	names := map[string]string{}
	for _, h := range s.Headers {
		names[strings.ToLower(h.Name)] = h.Value
		if IsRedacted(h.Value) {
			t.Errorf("replayed a redacted header %s: %s", h.Name, h.Value)
		}
	}
	for _, n := range []string{":authority", ":path", "cookie", "authorization", "x-api-key", "cf-access-client-secret"} {
		if _, ok := names[n]; ok {
			t.Errorf("replay kept %s", n)
		}
	}
	if names["accept"] == "" || names["user-agent"] == "" || names["referer"] != "https://www.example.com/login?next=%2F" {
		t.Errorf("replay headers %v", names)
	}
	s3 := ReplaySpec(*r.ByIndex(3))
	if s3.URL != "https://www.example.com/app.js?v=3" || s3.HTTPVersion != "1.1" || len(s3.Headers) != 1 || s3.Headers[0].Name != "Accept" {
		t.Errorf("replay 3: %+v", s3)
	}
	if s4 := ReplaySpec(*r.ByIndex(4)); s4.URL != "https://origin.example.net/admin" {
		t.Errorf("replay 4 url %q", s4.URL)
	}
}

func TestParseLimitsAndErrors(t *testing.T) {
	for _, tc := range []struct {
		name, in, err string
	}{
		{"empty", "  ", "empty file"},
		{"not json", "hello", "not a HAR file"},
		{"no log", `{"foo":1}`, `no "log"`},
	} {
		if _, err := Parse([]byte(tc.in), "x.har", Options{}); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
	big := make([]byte, MaxBytes+1)
	if _, err := Parse(big, "big.har", Options{}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("size cap: %v", err)
	}
	// Too many entries: truncated with a warning. BOM and odd types tolerated.
	var sb strings.Builder
	sb.WriteString("\xef\xbb\xbf{\"log\":{\"entries\":[")
	for i := 0; i < MaxEntries+3; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"request":{"method":"GET","url":"https://e.example/","headers":{"bad":"shape"}},"response":{"status":204,"headers":[]},"timings":{"wait":"7"}}`)
	}
	sb.WriteString("]}}")
	r, err := Parse([]byte(sb.String()), "many.har", Options{SlowMs: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries) != MaxEntries || !r.Truncated || r.TotalInFile != MaxEntries+3 || len(r.Warnings) != 2 {
		t.Fatalf("entries=%d truncated=%v total=%d warnings=%v", len(r.Entries), r.Truncated, r.TotalInFile, r.Warnings)
	}
	if !r.Entries[0].Slow || r.Entries[0].Timings.Wait != 7 {
		t.Errorf("string timing / slow threshold: %+v", r.Entries[0].Timings)
	}
}

func TestControlCharactersStripped(t *testing.T) {
	in := `{"log":{"entries":[{"request":{"method":"GET","url":"https://e.example/","headers":[{"name":"x-note","value":"a\u001b[31mred\u0007"}]},
		"response":{"status":403,"statusText":"Forbidden\u001b[2J","headers":[{"name":"content-type","value":"text/html"}],
		"content":{"mimeType":"text/html","text":"<title>Denied\u001b]0;pwned\u0007</title>"},"_error":"x\u009bdone"}}]}}`
	r, err := Parse([]byte(in), "c.har", Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := r.Entries[0]
	for _, s := range []string{e.StatusText, e.Title, e.Error, e.RequestHeaders[0].Value} {
		if strings.IndexFunc(s, isControl) >= 0 {
			t.Errorf("control character survived in %q", s)
		}
	}
	if e.StatusText != "Forbidden[2J" || e.Title != "Denied]0;pwned" {
		t.Errorf("status %q title %q", e.StatusText, e.Title)
	}
}

func TestSensitiveHeader(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"Cookie", true}, {"Set-Cookie", true}, {"Authorization", true}, {"Proxy-Authorization", true},
		{"X-API-Key", true}, {"x-auth-token", true}, {"X-Auth-Email", true}, {"cf-access-client-id", true},
		{"X-CSRF-Token", true}, {"x-amz-security-token", true}, {"Ocp-Apim-Subscription-Key", true},
		{"X-Session-Id", true}, {"x-db-password", true}, {"client-secret", true},
		{"Accept", false}, {"Accept-Encoding", false}, {"Cache-Control", false}, {"Content-Type", false},
		{":authority", false}, {"WWW-Authenticate", false}, {"Keep-Alive", false}, {"User-Agent", false},
		{"cf-ray", false}, {"cf-cache-status", false}, {"Referer", false}, {"Server-Timing", false},
	} {
		if got := SensitiveHeader(tc.name); got != tc.want {
			t.Errorf("SensitiveHeader(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSensitiveParam(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"token", true}, {"access_token", true}, {"auth", true}, {"key", true}, {"api_key", true},
		{"sig", true}, {"signature", true}, {"password", true}, {"secret", true}, {"code", true},
		{"accessToken", true}, {"apiKey", true}, {"X-Amz-Signature", true}, {"X-Amz-Credential", true},
		{"client_secret", true}, {"id_token", true}, {"sessionId", true}, {"apikey", true},
		{"page", false}, {"q", false}, {"author", false}, {"keyword", false}, {"v", false}, {"utm_source", false}, {"state", false},
	} {
		if got := SensitiveParam(tc.name); got != tc.want {
			t.Errorf("SensitiveParam(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRedactURLAndScrubText(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://example.com/a?b=1", "https://example.com/a?b=1"},
		{"https://example.com/?api_key=abc&x=1", "https://example.com/?api_key=REDACTED&x=1"},
		{"https://u:p@example.com/", "https://u:REDACTED@example.com/"},
		{"https://tok@example.com/", "https://REDACTED@example.com/"},
		{"/path?password=hunter2", "/path?password=REDACTED"},
		{"token=abc&page=1", "token=REDACTED&page=1"},
		{"", ""},
	} {
		if got := RedactURL(tc.in); got != tc.want {
			t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{"GET https://example.com/?token=abc · 200", "GET https://example.com/?token=REDACTED · 200"},
		{"Authorization: Bearer abc.def.ghi", "Authorization: REDACTED"},
		{"sent bearer abc123defghijklmnop to it", "sent bearer REDACTED to it"},
		{"Basic dXNlcjpwYXNz", "Basic REDACTED"},
		{"basic authentication failed for bearer tokens", "basic authentication failed for bearer tokens"},
		{"cookie: a=1; b=2", "cookie: REDACTED"},
		{"plain note about 403s", "plain note about 403s"},
	} {
		if got := ScrubText(tc.in); got != tc.want {
			t.Errorf("ScrubText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
