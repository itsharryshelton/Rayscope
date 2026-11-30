// Package cfips keeps the Cloudflare edge ranges used by probe.IsCloudflareIP
// current. It loads a cached copy of Cloudflare's public, unauthenticated IP
// list (https://api.cloudflare.com/client/v4/ips, with the China Network
// ranges) from the data directory and refreshes it in the background at most
// weekly. It never blocks a caller on the network and never fails: offline or
// on any error the cached or embedded list stays in use.
package cfips

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

const (
	// Endpoint is Cloudflare's public IP list, including jdcloud_cidrs.
	Endpoint = "https://api.cloudflare.com/client/v4/ips?networks=jdcloud"
	// MaxAge is how old the last check may be before a background refresh.
	MaxAge = 7 * 24 * time.Hour
	// FileName is the cache file in the data directory.
	FileName = "cf-ips.json"
	// EnvVar set to "off" disables network refreshes (cache/embedded only).
	EnvVar = "RAYSCOPE_CF_IPS"
)

// Cache is the on-disk copy of the list.
type Cache struct {
	FetchedAt time.Time `json:"fetchedAt"`       // last download of the list (HTTP 200)
	CheckedAt time.Time `json:"checkedAt"`       // last successful check (200 or 304 Not Modified)
	ETag      string    `json:"etag,omitempty"`  // HTTP ETag, sent back as If-None-Match
	IPv4      []string  `json:"ipv4"`            // ipv4_cidrs
	IPv6      []string  `json:"ipv6"`            // ipv6_cidrs
	China     []string  `json:"china,omitempty"` // jdcloud_cidrs (China Network)
}

// Status describes the ranges in use.
type Status struct {
	Source    string     `json:"source"` // live (checked by this process) | cache | embedded
	FetchedAt *time.Time `json:"fetchedAt,omitempty"`
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	AgeHours  float64    `json:"ageHours,omitempty"` // since the last successful check
	ETag      string     `json:"etag,omitempty"`
	IPv4      []string   `json:"ipv4"`
	IPv6      []string   `json:"ipv6"`
	China     []string   `json:"china,omitempty"`
	Error     string     `json:"error,omitempty"` // last refresh error; the list in use is still valid
	CacheFile string     `json:"cacheFile,omitempty"`
	Endpoint  string     `json:"endpoint"`
}

type state struct {
	cache  *Cache // nil = embedded
	source string
	err    string
	dir    string
}

var (
	cur       atomic.Pointer[state]
	startOnce sync.Once
	refreshMu sync.Mutex // one refresh at a time per process

	// endpoint and client are swapped by tests.
	endpoint = Endpoint
	client   = &http.Client{Timeout: 15 * time.Second}
)

func load() *state {
	if s := cur.Load(); s != nil {
		return s
	}
	return &state{source: "embedded"}
}

// Current reports which ranges are in use.
func Current() Status {
	s := load()
	st := Status{Source: s.source, Error: s.err, Endpoint: endpoint}
	if s.dir != "" {
		st.CacheFile = filepath.Join(s.dir, FileName)
	}
	if c := s.cache; c != nil {
		fa, ca := c.FetchedAt, c.CheckedAt
		st.FetchedAt, st.CheckedAt, st.ETag = &fa, &ca, c.ETag
		st.AgeHours = float64(int(time.Since(ca).Hours()*10)) / 10
		st.IPv4, st.IPv6, st.China = c.IPv4, c.IPv6, c.China
		return st
	}
	for _, p := range probe.EmbeddedCloudflareCIDRs {
		if strings.Contains(p, ":") {
			st.IPv6 = append(st.IPv6, p)
		} else {
			st.IPv4 = append(st.IPv4, p)
		}
	}
	st.China = probe.EmbeddedChinaCIDRs
	return st
}

// Start loads the cached list from dir and, if it is missing or older than
// MaxAge, refreshes it in the background; long-running processes look again
// daily. Only the first call per process does anything. It never blocks on
// the network. Refreshes are skipped in test binaries and when
// RAYSCOPE_CF_IPS=off.
func Start(dir string) {
	startOnce.Do(func() {
		Load(dir)
		if !networkAllowed() {
			return
		}
		var check func()
		check = func() {
			if Stale(load().cache, time.Now()) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_, _ = Refresh(ctx, dir)
				cancel()
			}
			time.AfterFunc(24*time.Hour, check)
		}
		go check()
	})
}

func networkAllowed() bool {
	return !testing.Testing() && !strings.EqualFold(os.Getenv(EnvVar), "off")
}

// Stale reports whether c needs a refresh at now.
func Stale(c *Cache, now time.Time) bool {
	return c == nil || now.Sub(c.CheckedAt) > MaxAge || now.Before(c.CheckedAt.Add(-time.Hour))
}

// Load applies the cached list in dir if it is present and valid. It reports
// whether the cache was used.
func Load(dir string) bool {
	embedded := func(msg string) bool {
		probe.SetCloudflareRanges(nil)
		cur.Store(&state{source: "embedded", dir: dir, err: msg})
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return embedded("")
	}
	var c Cache
	if err := json.Unmarshal(b, &c); err != nil {
		return embedded("cache unreadable: " + err.Error())
	}
	ps, err := c.prefixes()
	if err != nil {
		return embedded("cache invalid: " + err.Error())
	}
	probe.SetCloudflareRanges(ps)
	cur.Store(&state{cache: &c, source: "cache", dir: dir})
	return true
}

// prefixes validates the list: every entry parses, IPv4 entries are IPv4 and
// IPv6 entries IPv6, and there are enough of them to be the real list.
func (c *Cache) prefixes() ([]netip.Prefix, error) {
	if len(c.IPv4) < 5 || len(c.IPv6) < 2 {
		return nil, fmt.Errorf("only %d IPv4 and %d IPv6 ranges", len(c.IPv4), len(c.IPv6))
	}
	var out []netip.Prefix
	add := func(list []string, want4 *bool) error {
		for _, s := range list {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return err
			}
			if want4 != nil && p.Addr().Is4() != *want4 {
				return fmt.Errorf("%s is in the wrong address family list", s)
			}
			if p.Bits() < 8 {
				return fmt.Errorf("%s is implausibly large", s)
			}
			out = append(out, p.Masked())
		}
		return nil
	}
	t, f := true, false
	if err := add(c.IPv4, &t); err != nil {
		return nil, err
	}
	if err := add(c.IPv6, &f); err != nil {
		return nil, err
	}
	if err := add(c.China, nil); err != nil {
		return nil, err
	}
	return out, nil
}

type apiResponse struct {
	Success bool `json:"success"`
	Result  struct {
		IPv4  []string `json:"ipv4_cidrs"`
		IPv6  []string `json:"ipv6_cidrs"`
		China []string `json:"jdcloud_cidrs"`
		ETag  string   `json:"etag"`
	} `json:"result"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// Refresh fetches the list now (conditionally, with the cached ETag), applies
// it and writes the cache in dir. On failure the list in use is unchanged and
// the error is also recorded in Current().Error.
func Refresh(ctx context.Context, dir string) (Status, error) {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	prev := load()
	if prev.dir == "" {
		prev = &state{cache: prev.cache, source: prev.source, dir: dir}
	}
	fail := func(err error) (Status, error) {
		cur.Store(&state{cache: prev.cache, source: prev.source, dir: dir, err: err.Error()})
		return Current(), err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Rayscope (Cloudflare IP list refresh)")
	if prev.cache != nil && prev.cache.ETag != "" {
		req.Header.Set("If-None-Match", prev.cache.ETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fail(fmt.Errorf("fetch Cloudflare IP list: %w", err))
	}
	defer resp.Body.Close()
	now := time.Now()
	var c Cache
	switch {
	case resp.StatusCode == http.StatusNotModified && prev.cache != nil:
		c = *prev.cache
		c.CheckedAt = now
	case resp.StatusCode == http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return fail(fmt.Errorf("read Cloudflare IP list: %w", err))
		}
		var r apiResponse
		if err := json.Unmarshal(body, &r); err != nil {
			return fail(fmt.Errorf("decode Cloudflare IP list: %w", err))
		}
		if !r.Success {
			msg := "success=false"
			if len(r.Errors) > 0 {
				msg = r.Errors[0].Message
			}
			return fail(errors.New("Cloudflare IP list: " + msg))
		}
		etag := resp.Header.Get("ETag")
		c = Cache{FetchedAt: now, CheckedAt: now, ETag: etag, IPv4: r.Result.IPv4, IPv6: r.Result.IPv6, China: r.Result.China}
	default:
		return fail(fmt.Errorf("Cloudflare IP list: HTTP %d", resp.StatusCode))
	}
	ps, err := c.prefixes()
	if err != nil {
		return fail(fmt.Errorf("Cloudflare IP list rejected: %w", err))
	}
	probe.SetCloudflareRanges(ps)
	st := &state{cache: &c, source: "live", dir: dir}
	if err := writeCache(dir, &c); err != nil {
		st.err = "cache not saved: " + err.Error()
	}
	cur.Store(st)
	return Current(), nil
}

// writeCache writes the cache atomically (temp file + rename) so concurrent
// processes never see a partial file.
func writeCache(dir string, c *Cache) error {
	if dir == "" {
		return errors.New("no data directory")
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	rb := make([]byte, 6)
	_, _ = rand.Read(rb)
	path := filepath.Join(dir, FileName)
	tmp := path + ".tmp-" + hex.EncodeToString(rb)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
