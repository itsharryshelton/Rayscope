package probe

import (
	"math"
	"strings"
	"testing"
)

func fp(v float64) *float64 { return &v }

func eqF(a, b *float64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return math.Abs(*a-*b) < 1e-9
}

func TestParseServerTiming(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		want   []ServerTimingEntry
	}{
		{"cloudflare live (two headers, quoted desc)",
			[]string{`cfCacheStatus;desc="MISS"`, `cfEdge;dur=189,cfOrigin;dur=0,cfWorker;dur=83`},
			[]ServerTimingEntry{{Name: "cfCacheStatus", Desc: "MISS"}, {Name: "cfEdge", Dur: fp(189)}, {Name: "cfOrigin", Dur: fp(0)}, {Name: "cfWorker", Dur: fp(83)}}},
		{"changelog example with spaces",
			[]string{`cdn-cache; desc=DYNAMIC, edge; dur=20, origin; dur=100, cfWorker; dur=7`},
			[]ServerTimingEntry{{Name: "cdn-cache", Desc: "DYNAMIC"}, {Name: "edge", Dur: fp(20)}, {Name: "origin", Dur: fp(100)}, {Name: "cfWorker", Dur: fp(7)}}},
		{"name only and decimals",
			[]string{`miss, db;dur=53.2, app;dur=47.2;desc="App, logic"`},
			[]ServerTimingEntry{{Name: "miss"}, {Name: "db", Dur: fp(53.2)}, {Name: "app", Dur: fp(47.2), Desc: "App, logic"}}},
		{"escaped quote and semicolon inside desc",
			[]string{`x;desc="a \"b\"; c";dur=1`},
			[]ServerTimingEntry{{Name: "x", Desc: `a "b"; c`, Dur: fp(1)}}},
		{"first param wins, unknown params kept",
			[]string{`m;dur=1;dur=2;desc=a;desc=b;foo=bar`},
			[]ServerTimingEntry{{Name: "m", Dur: fp(1), Desc: "a", Params: map[string]string{"foo": "bar"}}}},
		{"spaces around equals",
			[]string{`m ; dur = 5 ; desc = "x"`},
			[]ServerTimingEntry{{Name: "m", Dur: fp(5), Desc: "x"}}},
		{"bad dur ignored, junk skipped, empty items",
			[]string{`, a;dur=abc, =junk, b;dur=2 garbage, c`},
			[]ServerTimingEntry{{Name: "a"}, {Name: "b", Dur: fp(2)}, {Name: "c"}}},
		{"cfL4 query-string desc",
			[]string{`cfL4;desc="?proto=TCP&rtt=13801&min_rtt=12000&rtt_var=2500&sent=5&recv=6&lost=0&retrans=0&sent_bytes=3000&recv_bytes=900&delivery_rate=120000&cwnd=10&unsent_bytes=0&cid=abc&ts=100&x=0"`},
			[]ServerTimingEntry{{Name: "cfL4", Desc: "?proto=TCP&rtt=13801&min_rtt=12000&rtt_var=2500&sent=5&recv=6&lost=0&retrans=0&sent_bytes=3000&recv_bytes=900&delivery_rate=120000&cwnd=10&unsent_bytes=0&cid=abc&ts=100&x=0"}}},
		{"unquoted cfL4 desc is kept whole",
			[]string{`cfL4;desc=?proto=TCP&rtt=1199&lost=0, cfEdge;dur=3`},
			[]ServerTimingEntry{{Name: "cfL4", Desc: "?proto=TCP&rtt=1199&lost=0"}, {Name: "cfEdge", Dur: fp(3)}}},
		{"empty", []string{""}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ParseServerTiming(c.values)
			if len(got) != len(c.want) {
				t.Fatalf("got %d entries %+v, want %d", len(got), got, len(c.want))
			}
			for i, w := range c.want {
				g := got[i]
				if g.Name != w.Name || g.Desc != w.Desc || !eqF(g.Dur, w.Dur) || len(g.Params) != len(w.Params) {
					t.Errorf("entry %d: got %+v (dur %v), want %+v", i, g, g.Dur, w)
				}
				for k, v := range w.Params {
					if g.Params[k] != v {
						t.Errorf("entry %d param %s = %q, want %q", i, k, g.Params[k], v)
					}
				}
			}
		})
	}
}

func TestCloudflareTiming(t *testing.T) {
	l4 := `cfL4;desc="?proto=TCP&rtt=13801&min_rtt=12000&rtt_var=2500&sent=5&recv=6&lost=1&retrans=2&delivery_rate=120000&cwnd=10"`
	cases := []struct {
		name      string
		values    []string
		viaCF     bool
		nilResult bool
		edge      *float64
		origin    *float64
		worker    *float64
		cache     string
		rtt       *float64
		summary   string
	}{
		{name: "cf names", values: []string{`cfEdge;dur=12,cfOrigin;dur=150`, l4}, edge: fp(12), origin: fp(150), rtt: fp(13.801),
			summary: "Origin 150 ms · edge 12 ms · client RTT 13.8 ms"},
		{name: "bare names via Cloudflare", values: []string{`cdn-cache; desc=DYNAMIC, edge; dur=20, origin; dur=100, cfWorker; dur=7`}, viaCF: true,
			edge: fp(20), origin: fp(100), worker: fp(7), cache: "DYNAMIC", summary: "Origin 100 ms · edge 20 ms · Worker 7 ms"},
		{name: "bare names elsewhere are not Cloudflare", values: []string{`edge;dur=20, origin;dur=100`}, nilResult: true},
		{name: "unrelated metrics", values: []string{`db;dur=5`}, viaCF: true, nilResult: true},
		{name: "cache status only", values: []string{`cfCacheStatus;desc="HIT"`}, cache: "HIT"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CloudflareTiming(ParseServerTiming(c.values), c.viaCF)
			if c.nilResult {
				if got != nil {
					t.Fatalf("want nil, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatal("got nil")
			}
			if !eqF(got.EdgeMs, c.edge) || !eqF(got.OriginMs, c.origin) || !eqF(got.WorkerMs, c.worker) || got.CacheStatus != c.cache {
				t.Errorf("got %+v", got)
			}
			var rtt *float64
			if got.L4 != nil {
				rtt = got.L4.RTTMs
			}
			if !eqF(rtt, c.rtt) {
				t.Errorf("rtt %v want %v", rtt, c.rtt)
			}
			if got.Summary() != c.summary && c.summary != "" {
				t.Errorf("summary %q want %q", got.Summary(), c.summary)
			}
		})
	}
}

func TestCFL4Fields(t *testing.T) {
	ct := CloudflareTiming(ParseServerTiming([]string{`cfL4;desc="?proto=QUIC&rtt=1199&min_rtt=1015&rtt_var=330&lost=3&retrans=4&delivery_rate=5000&cwnd=42&unsent_bytes=0"`}), false)
	l := ct.L4
	if l.Proto != "QUIC" || !eqF(l.RTTMs, fp(1.199)) || !eqF(l.MinRTTMs, fp(1.015)) || !eqF(l.RTTVarMs, fp(0.33)) {
		t.Fatalf("l4 %+v", l)
	}
	if *l.Lost != 3 || *l.Retrans != 4 || *l.DeliveryRate != 5000 || *l.Cwnd != 42 || *l.UnsentBytes != 0 || l.Sent != nil {
		t.Fatalf("l4 counters %+v", l)
	}
	fs := timingFlags(ct)
	if len(fs) != 2 || fs[0].Text != "Client RTT 1.2 ms" || fs[1].Level != "warn" || !strings.Contains(fs[1].Text, "3 lost, 4 retransmitted") {
		t.Fatalf("flags %+v", fs)
	}
}

func TestDetectServerTimingFlag(t *testing.T) {
	d := Detect(200, hs("server", "cloudflare", "cf-ray", "abc-LHR", "server-timing", `cfCacheStatus;desc="HIT"`, "server-timing", "cfEdge;dur=14,cfOrigin;dur=0,cfWorker;dur=21"), "", "")
	if len(d.ServerTiming) != 4 || d.CFTiming == nil || *d.CFTiming.EdgeMs != 14 {
		t.Fatalf("server timing: %+v %+v", d.ServerTiming, d.CFTiming)
	}
	found := false
	for _, f := range d.Flags {
		if f.Text == "Origin 0 ms · edge 14 ms · Worker 21 ms" {
			found = true
		}
	}
	if !found {
		t.Fatalf("flag missing: %+v", d.Flags)
	}
	slow := Detect(200, hs("cf-ray", "abc-LHR", "server-timing", "cfOrigin;dur=2500"), "", "")
	if slow.Flags[len(slow.Flags)-1].Level != "warn" {
		t.Fatalf("slow origin should warn: %+v", slow.Flags)
	}
}
