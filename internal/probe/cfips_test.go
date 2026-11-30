package probe

import (
	"net/netip"
	"sync"
	"testing"
)

func TestIsEdgeIP(t *testing.T) {
	extra, bad := ParsePrefixes([]string{"203.0.113.0/24", "2001:db8:1::/48", "198.51.100.7", "nope"})
	if len(bad) != 1 || bad[0] != "nope" {
		t.Fatalf("bad = %v", bad)
	}
	cases := []struct {
		ip        string
		cf, withX bool
	}{
		{"104.16.132.229", true, true},
		{"14.204.96.230", true, true}, // China Network (JD Cloud)
		{"203.0.113.9", false, true},
		{"[2001:db8:1::5]", false, true},
		{"198.51.100.7", false, true},
		{"198.51.100.8", false, false},
		{"8.8.8.8", false, false},
		{"not-an-ip", false, false},
	}
	for _, c := range cases {
		if got := IsCloudflareIP(c.ip); got != c.cf {
			t.Errorf("IsCloudflareIP(%s) = %v, want %v", c.ip, got, c.cf)
		}
		if got := IsEdgeIP(c.ip, extra); got != c.withX {
			t.Errorf("IsEdgeIP(%s, extra) = %v, want %v", c.ip, got, c.withX)
		}
	}
}

func TestParsePrefixesMasks(t *testing.T) {
	ps, _ := ParsePrefixes([]string{" 203.0.113.77/24 ", "::ffff:192.0.2.1"})
	if len(ps) != 2 || ps[0].String() != "203.0.113.0/24" || ps[1].String() != "192.0.2.1/32" {
		t.Errorf("got %v", ps)
	}
}

func TestSetCloudflareRanges(t *testing.T) {
	defer SetCloudflareRanges(nil)
	SetCloudflareRanges([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if !IsCloudflareIP("192.0.2.1") || IsCloudflareIP("104.16.0.1") {
		t.Error("swapped list not in use")
	}
	if got := CloudflareRanges(); len(got) != 1 || got[0] != "192.0.2.0/24" {
		t.Errorf("CloudflareRanges = %v", got)
	}
	SetCloudflareRanges(nil)
	if !IsCloudflareIP("104.16.0.1") || IsCloudflareIP("192.0.2.1") {
		t.Error("nil should restore the embedded list")
	}
}

// TestSetCloudflareRangesConcurrent is meaningful under -race.
func TestSetCloudflareRangesConcurrent(t *testing.T) {
	defer SetCloudflareRanges(nil)
	alt := []netip.Prefix{netip.MustParsePrefix("104.16.0.0/13")}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if !IsCloudflareIP("104.16.0.1") {
					t.Error("104.16.0.1 must be Cloudflare in both lists")
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if j%2 == 0 {
					SetCloudflareRanges(alt)
				} else {
					SetCloudflareRanges(nil)
				}
			}
		}()
	}
	wg.Wait()
}
