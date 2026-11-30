package app

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"reflect"
	"strings"
)

// Bridge serves the UI over HTTP on loopback, exposing App methods at
// POST /api/<Method> with a JSON array of arguments. Every call must carry the
// per-process token, which is injected into the served index.html, so other
// local web pages cannot drive the tool (no CSRF/SSRF via the browser).
type Bridge struct {
	App    *App
	Assets fs.FS
	Token  string
}

// bodyLimit caps a call's JSON arguments. ImportHAR carries a whole HAR file
// (up to har.MaxBytes = 50 MB, which grows when JSON-escaped into a string
// argument), so it alone gets more room; the bridge is loopback-only and
// token-gated, so only the served page can send it.
func bodyLimit(method string) int64 {
	if method == "ImportHAR" {
		return 80 << 20
	}
	return 10 << 20
}

// NewBridge creates a bridge with a random token.
func NewBridge(a *App, assets fs.FS) *Bridge {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &Bridge{App: a, Assets: assets, Token: hex.EncodeToString(b)}
}

// contentSecurityPolicy allows only the bridge's own scripts, styles and
// API: no inline or remote script, no plugins, no framing. Inline styles are
// allowed because the UI sets element.style (and an inline style is no
// script-injection vector); everything is built with text nodes anyway.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; " +
	"form-action 'none'; frame-ancestors 'none'"

// securityHeaders are set on every bridge response, errors included.
func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w.Header())
	host := r.Host
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
		http.Error(w, "forbidden host", http.StatusForbidden) // DNS rebinding guard
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		b.api(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" {
		path = "index.html"
	}
	data, err := fs.ReadFile(b.Assets, path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(path, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data = []byte(strings.Replace(string(data), "<head>", `<head><meta name="bridge-token" content="`+b.Token+`">`, 1))
	case strings.HasSuffix(path, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case strings.HasSuffix(path, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(path, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (b *Bridge) api(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Bridge-Token")), []byte(b.Token)) != 1 {
		http.Error(w, "bad token", http.StatusForbidden)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/")
	m := reflect.ValueOf(b.App).MethodByName(name)
	if !m.IsValid() {
		http.Error(w, "unknown method "+name, http.StatusNotFound)
		return
	}
	limit := bodyLimit(name)
	body, _ := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if int64(len(body)) > limit {
		http.Error(w, fmt.Sprintf("%s: request too large (limit %d MB)", name, limit>>20), http.StatusRequestEntityTooLarge)
		return
	}
	var raw []json.RawMessage
	if len(body) > 0 {
		if err := json.Unmarshal(body, &raw); err != nil {
			http.Error(w, "args must be a JSON array", http.StatusBadRequest)
			return
		}
	}
	mt := m.Type()
	if len(raw) > mt.NumIn() {
		http.Error(w, fmt.Sprintf("%s takes %d args", name, mt.NumIn()), http.StatusBadRequest)
		return
	}
	args := make([]reflect.Value, mt.NumIn())
	for i := range args {
		p := reflect.New(mt.In(i))
		if i < len(raw) && string(raw[i]) != "null" {
			if err := json.Unmarshal(raw[i], p.Interface()); err != nil {
				http.Error(w, fmt.Sprintf("arg %d: %v", i, err), http.StatusBadRequest)
				return
			}
		}
		args[i] = p.Elem()
	}
	out := m.Call(args)
	w.Header().Set("Content-Type", "application/json")
	var result any
	for _, v := range out {
		if v.Type().Implements(reflect.TypeOf((*error)(nil)).Elem()) {
			if !v.IsNil() {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": v.Interface().(error).Error()})
				return
			}
			continue
		}
		result = v.Interface()
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
}
