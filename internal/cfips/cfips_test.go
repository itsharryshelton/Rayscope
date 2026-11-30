package cfips

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

const liveBody = `{"result":{"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","192.0.2.0/24"],
"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32"],"jdcloud_cidrs":["14.204.96.224/27"],"etag":"abc"},"success":true,"errors":[],"messages":[]}`

// fake serves liveBody with an ETag and answers 304 to a matching
// If-None-Match. It counts requests.
func fake(t *testing.T, body string, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// use points the package at srv and restores everything afterwards.
func use(t *testing.T, url string) {
	t.Helper()
	old := endpoint
	endpoint = url
	t.Cleanup(func() {
		endpoint = old
		cur.Store(nil)
		probe.SetCloudflareRanges(nil)
	})
}

func TestRefreshAppliesAndCaches(t *testing.T) {
	srv, n := fake(t, liveBody, 200)
	use(t, srv.URL)
	dir := t.TempDir()
	st, err := Refresh(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Source != "live" || st.ETag != `"v1"` || len(st.IPv4) != 5 || len(st.China) != 1 {
		t.Fatalf("status = %+v", st)
	}
	if !probe.IsCloudflareIP("192.0.2.10") || probe.IsCloudflareIP("104.16.0.1") {
		t.Error("fetched list not applied")
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
		t.Fatal("cache not written:", err)
	}

	// A second refresh sends If-None-Match and keeps the list on 304.
	cur.Store(&state{cache: load().cache, source: "cache", dir: dir})
	st, err = Refresh(context.Background(), dir)
	if err != nil || st.Source != "live" || len(st.IPv4) != 5 {
		t.Fatalf("304 refresh: %+v %v", st, err)
	}
	if n.Load() != 2 {
		t.Errorf("requests = %d", n.Load())
	}

	// A fresh process loads the cache without the network.
	probe.SetCloudflareRanges(nil)
	cur.Store(nil)
	if !Load(dir) {
		t.Fatal("cache not loaded")
	}
	if Current().Source != "cache" || !probe.IsCloudflareIP("192.0.2.10") {
		t.Errorf("after Load: %+v", Current())
	}
}

func TestRefreshFailuresKeepList(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		status int
		want   string
	}{
		{"http error", "nope", 500, "HTTP 500"},
		{"bad json", "{", 200, "decode"},
		{"not success", `{"success":false,"errors":[{"message":"rate limited"}]}`, 200, "rate limited"},
		{"too few ranges", `{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24"],"ipv6_cidrs":["2400:cb00::/32"]}}`, 200, "rejected"},
		{"wrong family", strings.Replace(liveBody, `"2606:4700::/32"`, `"10.0.0.0/8"`, 1), 200, "wrong address family"},
		{"absurd range", strings.Replace(liveBody, `"192.0.2.0/24"`, `"0.0.0.0/0"`, 1), 200, "implausibly large"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := fake(t, c.body, c.status)
			use(t, srv.URL)
			_, err := Refresh(context.Background(), t.TempDir())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			st := Current()
			if st.Source != "embedded" || st.Error == "" || !probe.IsCloudflareIP("104.16.0.1") {
				t.Errorf("list should stay embedded with the error recorded: %+v", st)
			}
		})
	}
}

func TestRefreshOffline(t *testing.T) {
	srv, _ := fake(t, liveBody, 200)
	url := srv.URL
	srv.Close()
	use(t, url)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Refresh(ctx, t.TempDir()); err == nil {
		t.Fatal("want an error when offline")
	}
	if !probe.IsCloudflareIP("104.16.0.1") {
		t.Error("embedded list must stay in use offline")
	}
}

func TestLoadRejectsBadCache(t *testing.T) {
	use(t, "http://127.0.0.1:0")
	dir := t.TempDir()
	write := func(v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, FileName), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(Cache{IPv4: []string{"192.0.2.0/24"}, IPv6: []string{"2400:cb00::/32"}})
	if Load(dir) || Current().Source != "embedded" || Current().Error == "" {
		t.Errorf("short list must be rejected: %+v", Current())
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if Load(dir) {
		t.Error("garbage cache must be rejected")
	}
	if Load(t.TempDir()) || Current().Error != "" {
		t.Errorf("missing cache is not an error: %+v", Current())
	}
}

func TestStale(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		checked time.Time
		want    bool
	}{
		{"fresh", now.Add(-time.Hour), false},
		{"six days", now.Add(-6 * 24 * time.Hour), false},
		{"eight days", now.Add(-8 * 24 * time.Hour), true},
		{"future clock", now.Add(48 * time.Hour), true},
	}
	for _, c := range cases {
		if got := Stale(&Cache{CheckedAt: c.checked}, now); got != c.want {
			t.Errorf("%s: Stale = %v, want %v", c.name, got, c.want)
		}
	}
	if !Stale(nil, now) {
		t.Error("no cache is stale")
	}
}

func TestEmbeddedStatus(t *testing.T) {
	use(t, Endpoint)
	st := Current()
	if st.Source != "embedded" || len(st.IPv4) != 15 || len(st.IPv6) != 7 || len(st.China) == 0 {
		t.Errorf("embedded status = %+v", st)
	}
}
