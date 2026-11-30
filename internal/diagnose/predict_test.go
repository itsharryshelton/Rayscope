package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
)

func TestCanonicalMode(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "auto": "", "off": "off", "Flexible": "flexible", "full": "full", "strict": "strict",
		"Full (strict)": "strict", "full-strict": "strict", "full_strict": "strict",
		"origin_pull": "origin_pull", "Strict (SSL-Only Origin Pull)": "origin_pull", "ssl-only": "origin_pull",
	} {
		got, ok := CanonicalMode(in)
		if !ok || got != want {
			t.Errorf("CanonicalMode(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := CanonicalMode("medium"); ok {
		t.Error("an unknown mode should be rejected")
	}
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		in             Spec
		host, path     string
		slow, https    int
		ips            []string
		wantErr, sslIs string
	}{
		{in: Spec{Host: "WWW.Example.com"}, host: "www.example.com", path: "/", slow: 30000, https: 443},
		{in: Spec{Host: "https://www.example.com/api/x?y=1"}, host: "www.example.com", path: "/api/x?y=1", slow: 30000, https: 443},
		{in: Spec{Host: "www.example.com/login", Path: ""}, host: "www.example.com", path: "/login", slow: 30000, https: 443},
		{in: Spec{Host: "www.example.com:8443", Path: "health"}, host: "www.example.com", path: "/health", slow: 30000, https: 443},
		{in: Spec{Host: "a.test", SlowMs: 500000, HTTPSPort: 8443}, host: "a.test", path: "/", slow: 125000, https: 8443},
		{in: Spec{Host: "a.test", OriginIPs: []string{"203.0.113.1, 203.0.113.2", " [2001:db8::1] "}}, host: "a.test", path: "/", slow: 30000, https: 443,
			ips: []string{"203.0.113.1", "203.0.113.2", "2001:db8::1"}},
		{in: Spec{Host: "a.test", SSLMode: "Full (strict)"}, host: "a.test", path: "/", slow: 30000, https: 443, sslIs: "strict"},
		{in: Spec{Host: ""}, wantErr: "host is required"},
		{in: Spec{Host: "a.test", SSLMode: "bogus"}, wantErr: "unknown SSL/TLS mode"},
		{in: Spec{Host: "a b.test"}, wantErr: "invalid host"},
	}
	for _, tt := range tests {
		got, err := Normalize(tt.in)
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Normalize(%+v) err = %v, want %q", tt.in, err, tt.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("Normalize(%+v): %v", tt.in, err)
			continue
		}
		if got.Host != tt.host || got.Path != tt.path || got.SlowMs != tt.slow || got.HTTPSPort != tt.https || got.HTTPPort != 80 || got.TimeoutMs != 10000 {
			t.Errorf("Normalize(%+v) = host %s path %s slow %d https %d http %d timeout %d", tt.in, got.Host, got.Path, got.SlowMs, got.HTTPSPort, got.HTTPPort, got.TimeoutMs)
		}
		if tt.ips != nil && strings.Join(got.OriginIPs, ",") != strings.Join(tt.ips, ",") {
			t.Errorf("ips = %v, want %v", got.OriginIPs, tt.ips)
		}
		if got.SSLMode != tt.sslIs {
			t.Errorf("ssl = %q, want %q", got.SSLMode, tt.sslIs)
		}
	}
}

func TestSlowFinding(t *testing.T) {
	tests := []struct {
		name  string
		h     *HTTPCheck
		works string // "-" = no finding
	}{
		{"nil", nil, "-"},
		{"fast", &HTTPCheck{URL: "https://a.test/", Status: 200, TTFBMs: 300, CapMs: 30000}, "-"},
		{"slowish", &HTTPCheck{URL: "https://a.test/", Status: 200, TTFBMs: 12000, CapMs: 30000}, ""},
		{"slow", &HTTPCheck{URL: "https://a.test/", Status: 200, TTFBMs: 70000, CapMs: 125000}, "risk"},
		{"near limit", &HTTPCheck{URL: "https://a.test/", Status: 200, TTFBMs: 110000, CapMs: 125000}, "risk"},
		{"timed out at short cap", &HTTPCheck{URL: "https://a.test/", TimedOut: true, CapMs: 30000, Error: "timeout"}, "risk"},
		{"timed out at 125 s", &HTTPCheck{URL: "https://a.test/", TimedOut: true, CapMs: 125000, Error: "timeout"}, "no"},
	}
	for _, tt := range tests {
		f, ok := slowFinding(tt.h, tlsModes)
		switch {
		case tt.works == "-" && ok:
			t.Errorf("%s: unexpected finding %+v", tt.name, f)
		case tt.works != "-" && !ok:
			t.Errorf("%s: no finding", tt.name)
		case ok && (f.works != tt.works || f.code != "524"):
			t.Errorf("%s: works=%q code=%s, want %q 524", tt.name, f.works, f.code, tt.works)
		}
	}
}

func TestEdgeVerdict(t *testing.T) {
	tests := []struct {
		name  string
		e     *Edge
		level string
		code  string
		title string
	}{
		{"origin 521", &Edge{URL: "https://a.test/", Status: 521, Cloudflare: true, ErrorCode: "521", RayID: "x-LHR"}, "bad", "521", "Edge returns 521"},
		{"530 with 1016", &Edge{URL: "https://a.test/", Status: 530, Cloudflare: true, ErrorCode: "1016"}, "bad", "530", "error 1016"},
		{"healthy", &Edge{URL: "https://a.test/", Status: 200, Cloudflare: true, Colo: "LHR"}, "ok", "edge", "Edge answers 200 through Cloudflare (LHR)"},
		{"origin 503", &Edge{URL: "https://a.test/", Status: 503, Cloudflare: true}, "warn", "edge", "passes through a 503"},
		{"waf block", &Edge{URL: "https://a.test/", Status: 403, Cloudflare: true, BlockKind: "Block page"}, "info", "edge", "Block page"},
		{"not cloudflare", &Edge{URL: "https://a.test/", Status: 200, CDN: "Akamai"}, "warn", "edge", "isn't served through Cloudflare (Akamai)"},
		{"unreachable", &Edge{URL: "https://a.test/", Error: "dial tcp: lookup a.test: no such host"}, "bad", "edge", "No response from the edge"},
	}
	for _, tt := range tests {
		v, ok := edgeVerdict(tt.e, "a.test")
		if !ok || v.Level != tt.level || v.Code != tt.code || !strings.Contains(v.Title, tt.title) {
			t.Errorf("%s: %+v, want level %s code %s title ~%q", tt.name, v, tt.level, tt.code, tt.title)
		}
	}
	if _, ok := edgeVerdict(nil, "a.test"); ok {
		t.Error("nil edge should give no verdict")
	}
	if c := causes["530/1016"]; !strings.Contains(c.cause, "1016") {
		t.Error("530/1016 cause missing")
	}
}

func TestFromSnapshot(t *testing.T) {
	on := true
	pulled := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	snap := &cfcli.Snapshot{PulledAt: pulled, Zones: []cfcli.Zone{
		{Name: "example.com", Plan: "Pro Website", AOP: &on, Settings: map[string]string{"ssl": "strict", "always_use_https": "on"}, Records: []cfcli.Record{
			{Type: "A", Name: "example.com", Content: "203.0.113.10", Proxied: true},
			{Type: "AAAA", Name: "example.com", Content: "2606:4700::6810:1", Proxied: true}, // a Cloudflare address
			{Type: "CNAME", Name: "www.example.com", Content: "example.com", Proxied: true},
			{Type: "CNAME", Name: "shop.example.com", Content: "shops.saas-host.net", Proxied: true},
			{Type: "A", Name: "worker.example.com", Content: "192.0.2.1", Proxied: true},
			{Type: "A", Name: "*.example.com", Content: "198.51.100.20", Proxied: false},
		}},
		{Name: "api.example.com", Records: []cfcli.Record{{Type: "A", Name: "v1.api.example.com", Content: "198.51.100.30", Proxied: true}}},
	}}
	tests := []struct {
		host     string
		zone     string
		ssl      string
		ips      []string
		external []string
		note     string
	}{
		{host: "example.com", zone: "example.com", ssl: "strict", ips: []string{"203.0.113.10"}},
		{host: "www.example.com", zone: "example.com", ssl: "strict", ips: []string{"203.0.113.10"}},
		{host: "shop.example.com", zone: "example.com", external: []string{"shops.saas-host.net"}, note: "outside the pulled account"},
		{host: "worker.example.com", zone: "example.com", note: "placeholder"},
		{host: "random.example.com", zone: "example.com", ips: []string{"198.51.100.20"}},
		{host: "v1.api.example.com", zone: "api.example.com", ips: []string{"198.51.100.30"}, note: "no zone settings"},
		{host: "other.net", note: "No zone"},
	}
	for _, tt := range tests {
		z, targets, ext, notes := FromSnapshot(snap, tt.host)
		var ips []string
		for _, tg := range targets {
			ips = append(ips, tg.IP)
		}
		zn, ssl := "", ""
		if z != nil {
			zn, ssl = z.Name, z.SSL
		}
		if zn != tt.zone || (tt.ssl != "" && ssl != tt.ssl) {
			t.Errorf("%s: zone %q ssl %q, want %q %q", tt.host, zn, ssl, tt.zone, tt.ssl)
		}
		if strings.Join(ips, ",") != strings.Join(tt.ips, ",") {
			t.Errorf("%s: ips %v, want %v", tt.host, ips, tt.ips)
		}
		if strings.Join(ext, ",") != strings.Join(tt.external, ",") {
			t.Errorf("%s: external %v, want %v", tt.host, ext, tt.external)
		}
		if tt.note != "" && !strings.Contains(strings.Join(notes, " | "), tt.note) {
			t.Errorf("%s: notes %v, want one containing %q", tt.host, notes, tt.note)
		}
	}
	z, targets, _, _ := FromSnapshot(snap, "www.example.com")
	if z.AOP == nil || !*z.AOP || z.Plan != "Pro Website" || z.AlwaysUseHTTPS != "on" || z.PulledAt == nil || !z.PulledAt.Equal(pulled) {
		t.Errorf("zone info not carried over: %+v", z)
	}
	if len(targets) != 1 || !strings.Contains(targets[0].Source, "via CNAME www.example.com") || !strings.Contains(targets[0].Source, "(proxied)") {
		t.Errorf("target source should describe the CNAME hop: %+v", targets)
	}
}

func TestSummaryAndCompact(t *testing.T) {
	r := &Result{Host: "a.test", Path: "/", SSLMode: "strict", SSLModeLabel: "Full (strict)",
		Edge:    &Edge{Status: 526, Cloudflare: true, ErrorCode: "526", RayID: "x-LHR", CDN: "Cloudflare"},
		Origins: []Origin{{IP: "203.0.113.5", TCP: []PortCheck{{Port: 443, State: "open", Ms: 12}, {Port: 80, State: "refused"}}, TLS: &TLSCheck{OK: true, Version: "TLS 1.3"}}},
		Modes: []ModePrediction{
			{Mode: "off", Label: "Off", Works: "no", Code: "521"}, {Mode: "flexible", Label: "Flexible", Works: "no", Code: "521"},
			{Mode: "full", Label: "Full", Works: "yes"}, {Mode: "strict", Label: "Full (strict)", Current: true, Works: "no", Code: "526"},
			{Mode: "origin_pull", Label: "Strict (SSL-only origin pull)", Works: "no", Code: "526"},
		}}
	s := r.Summary()
	for _, want := range []string{"edge 526", "Full (strict): 526", "works under Full", "1 origin IP(s)"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q missing %q", s, want)
		}
	}
	c := r.Compact("hid")
	if c.HistoryID != "hid" || len(c.Origins) != 1 || !strings.Contains(c.Origins[0].TCP, ":443 open") || !strings.Contains(c.Edge, "526") {
		t.Errorf("compact = %+v", c)
	}
}
