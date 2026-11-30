package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testBridge serves assets from <tmp>/root, with a secret file next to (not
// inside) the root to catch path traversal.
func testBridge(t *testing.T) *Bridge {
	t.Helper()
	t.Setenv("RAYSCOPE_HOME", t.TempDir())
	tmp := t.TempDir()
	root := filepath.Join(tmp, "root")
	if err := os.MkdirAll(filepath.Join(root, "js"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(root, "index.html"):    "<!doctype html><html><head><title>t</title></head><body></body></html>",
		filepath.Join(root, "js", "core.js"): "export const x = 1;",
		filepath.Join(tmp, "secret.txt"):     "TOP-SECRET",
	}
	for p, c := range files {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New("app")
	if err != nil {
		t.Fatal(err)
	}
	return NewBridge(a, os.DirFS(root))
}

type req struct {
	method, path, host, token, body string
}

func (b *Bridge) do(r req) *httptest.ResponseRecorder {
	if r.method == "" {
		r.method = http.MethodGet
	}
	hr := httptest.NewRequest(r.method, "http://127.0.0.1/", strings.NewReader(r.body))
	hr.URL.Path = r.path
	hr.Host = r.host
	if hr.Host == "" {
		hr.Host = "127.0.0.1:47821"
	}
	if r.token != "" {
		hr.Header.Set("X-Bridge-Token", r.token)
	}
	w := httptest.NewRecorder()
	b.ServeHTTP(w, hr)
	return w
}

func TestBridgeRequests(t *testing.T) {
	b := testBridge(t)
	cases := []struct {
		name   string
		r      req
		status int
		body   string // substring expected in the response body
	}{
		{"index with token", req{path: "/"}, 200, `<meta name="bridge-token" content="` + b.Token + `">`},
		{"static js", req{path: "/js/core.js"}, 200, "export const x"},
		{"localhost host", req{path: "/", host: "localhost:8080"}, 200, "bridge-token"},
		{"ipv6 loopback host", req{path: "/", host: "[::1]:8080"}, 200, "bridge-token"},
		{"non-loopback host", req{path: "/", host: "evil.example:47821"}, 403, "forbidden host"},
		{"rebinding to loopback name", req{path: "/", host: "127.0.0.1.evil.example"}, 403, "forbidden host"},
		{"api via foreign host", req{method: "POST", path: "/api/ActiveCustomer", host: "evil.example", token: b.Token}, 403, "forbidden host"},
		{"api without token", req{method: "POST", path: "/api/ActiveCustomer", body: "[]"}, 403, "bad token"},
		{"api bad token", req{method: "POST", path: "/api/ActiveCustomer", token: "0123", body: "[]"}, 403, "bad token"},
		{"api GET", req{path: "/api/ActiveCustomer", token: b.Token}, 405, "POST only"},
		{"api unknown method", req{method: "POST", path: "/api/NoSuchMethod", token: b.Token, body: "[]"}, 404, "unknown method"},
		{"api unexported method", req{method: "POST", path: "/api/api", token: b.Token, body: "[]"}, 404, "unknown method"},
		{"api ok", req{method: "POST", path: "/api/ActiveCustomer", token: b.Token, body: "[]"}, 200, `"result":""`},
		{"api too many args", req{method: "POST", path: "/api/ActiveCustomer", token: b.Token, body: "[1,2]"}, 400, "takes 0 args"},
		{"api args not array", req{method: "POST", path: "/api/SetKeepSecrets", token: b.Token, body: `{"on":true}`}, 400, "JSON array"},
		{"api wrong arg type", req{method: "POST", path: "/api/SetKeepSecrets", token: b.Token, body: `["yes"]`}, 400, "arg 0"},
		{"traversal dotdot", req{path: "/../secret.txt"}, 404, ""},
		{"traversal nested", req{path: "/js/../../secret.txt"}, 404, ""},
		{"traversal backslash", req{path: `/..\secret.txt`}, 404, ""},
		{"traversal absolute", req{path: "//" + filepath.ToSlash(filepath.Join(os.TempDir(), "x"))}, 404, ""},
		{"missing file", req{path: "/nope.js"}, 404, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := b.do(c.r)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, c.status, w.Body.String())
			}
			if c.body != "" && !strings.Contains(w.Body.String(), c.body) {
				t.Errorf("body %q missing %q", w.Body.String(), c.body)
			}
			if strings.Contains(w.Body.String(), "TOP-SECRET") {
				t.Error("file outside the asset root was served")
			}
			h := w.Header()
			if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
				!strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") ||
				h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
				h.Get("Referrer-Policy") != "no-referrer" {
				t.Errorf("security headers missing: %v", h)
			}
		})
	}
}

func TestBridgeCallsMethodWithArgs(t *testing.T) {
	b := testBridge(t)
	w := b.do(req{method: "POST", path: "/api/SetKeepSecrets", token: b.Token, body: "[true]"})
	if w.Code != 200 {
		t.Fatalf("SetKeepSecrets: %d %s", w.Code, w.Body)
	}
	w = b.do(req{method: "POST", path: "/api/KeepSecrets", token: b.Token})
	var out struct{ Result bool }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || !out.Result {
		t.Errorf("KeepSecrets after set = %s (%v)", w.Body, err)
	}
	// An App method returning an error becomes a 500 with {"error": …}.
	w = b.do(req{method: "POST", path: "/api/SetActiveCustomer", token: b.Token, body: `["ghost"]`})
	if w.Code != 500 || !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("error result: %d %s", w.Code, w.Body)
	}
}
