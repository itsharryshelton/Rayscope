package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func TestBridgeBodyLimits(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{ctx: context.Background(), svc: &service.Service{Store: st, Source: "app"}}
	b := NewBridge(a, fstest.MapFS{})
	call := func(method string, args ...any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(args)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/"+method, strings.NewReader(string(body)))
		req.Header.Set("X-Bridge-Token", b.Token)
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		return rec
	}
	big := strings.Repeat("x", 11<<20)

	// Ordinary methods keep the 10 MB cap, with a clear error.
	if rec := call("HistoryGet", big); rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "too large") {
		t.Errorf("HistoryGet with 11 MB: %d %s", rec.Code, rec.Body.String()[:min(80, rec.Body.Len())])
	}
	// ImportHAR may carry more: the body reaches the method (which rejects non-HAR text).
	rec := call("ImportHAR", big, "big.har")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "not a HAR file") {
		t.Errorf("ImportHAR with 11 MB: %d %s", rec.Code, rec.Body.String())
	}
	// A real (small) HAR goes through end to end.
	rec = call("ImportHAR", `{"log":{"entries":[{"request":{"method":"GET","url":"https://www.example.com/?token=abc"},"response":{"status":200,"headers":[]}}]}}`, "x.har")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "abc") || !strings.Contains(rec.Body.String(), "token=REDACTED") {
		t.Errorf("ImportHAR small: %d %s", rec.Code, rec.Body.String())
	}
}
