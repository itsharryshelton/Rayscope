package exposure

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// fakeDoer returns canned results keyed by "ip:port" (port from the URL
// scheme: https=443, http=80), falling back to the bare pinned IP for either
// port. "" is the edge (no ResolveIP).
func fakeDoer(byKey map[string]*probe.RequestResult) Doer {
	return func(_ context.Context, spec probe.RequestSpec) *probe.RequestResult {
		port := "443"
		if u, err := url.Parse(spec.URL); err == nil && u.Scheme == "http" {
			port = "80"
		}
		if spec.ResolveIP != "" {
			if r, ok := byKey[spec.ResolveIP+":"+port]; ok {
				return r
			}
		}
		if r, ok := byKey[spec.ResolveIP]; ok {
			return r
		}
		return &probe.RequestResult{Error: "dial tcp " + spec.ResolveIP + ":" + port + ": connect: connection refused"}
	}
}

func hopResult(status int, cdn, body string, cf bool) *probe.RequestResult {
	return &probe.RequestResult{Hops: []probe.Hop{{
		Status: status, BodyIsText: true, Body: body, RemoteIsCF: cf,
		Detect: probe.Detection{CDN: cdn},
	}}}
}

func refused(addr string) *probe.RequestResult {
	return &probe.RequestResult{Hops: []probe.Hop{{Status: 0, Error: "dial tcp " + addr + ": connectex: No connection could be made because the target machine actively refused it."}}}
}

func hasFlag(r *Result, level string) bool {
	for _, f := range r.Flags {
		if f.Level == level {
			return true
		}
	}
	return false
}

func TestAnalyseExposedOrigin(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "<html>hello world this is the site</html>", true)
	origin := hopResult(200, "", "<html>hello world this is the site</html>", false)
	do := fakeDoer(map[string]*probe.RequestResult{"": edge, "203.0.113.10": origin})
	r := Analyse(context.Background(), do, Spec{Host: "www.example.com", OriginIPs: []string{"203.0.113.10"}})
	if !r.BehindCF {
		t.Error("should detect Cloudflare edge")
	}
	if !r.Exposed || r.Origins[0].Verdict != "exposed" {
		t.Errorf("origin serving the same body should be exposed, got %q", r.Origins[0].Verdict)
	}
	if len(r.Origins[0].Ports) != 2 || r.Origins[0].Ports[0].Port != 443 || r.Origins[0].Ports[1].Port != 80 {
		t.Errorf("want per-port results for 443 and 80, got %+v", r.Origins[0].Ports)
	}
}

func TestAnalyseProtectedOrigin(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "the real site body", true)
	do := fakeDoer(map[string]*probe.RequestResult{"": edge}) // origin IP not in map -> refused on both ports
	r := Analyse(context.Background(), do, Spec{Host: "www.example.com", OriginIPs: []string{"203.0.113.10"}})
	if r.Exposed {
		t.Error("unreachable origin must not be exposed")
	}
	if r.Origins[0].Verdict != "unreachable" {
		t.Errorf("verdict = %q, want unreachable", r.Origins[0].Verdict)
	}
}

func TestAnalyseStatusZeroIsUnreachable(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "body", true)
	dead := &probe.RequestResult{Hops: []probe.Hop{{Status: 0, Error: "dial tcp: i/o timeout"}}}
	do := fakeDoer(map[string]*probe.RequestResult{"": edge, "203.0.113.1": dead})
	r := Analyse(context.Background(), do, Spec{Host: "x.example.com", OriginIPs: []string{"203.0.113.1"}})
	if r.Origins[0].Verdict != "unreachable" || r.Origins[0].Reached {
		t.Errorf("status-0 hop should be unreachable/not reached, got %+v", r.Origins[0])
	}
}

func TestAnalyseCloudflareIPSkipped(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "body", true)
	do := fakeDoer(map[string]*probe.RequestResult{"": edge})
	r := Analyse(context.Background(), do, Spec{Host: "x.example.com", OriginIPs: []string{"104.16.123.96"}})
	if r.Origins[0].Verdict != "cloudflare" {
		t.Errorf("Cloudflare IP should be flagged as edge, got %q", r.Origins[0].Verdict)
	}
	if r.Exposed {
		t.Error("a Cloudflare IP is not an exposure")
	}
}

// The real case behind this check: edge 521, :443 refused, :80 serves a
// registrar parking page. The IP is reachable off-Cloudflare — not
// "unreachable", not protected.
func TestAnalyseHTTPOnlyParkingIsReachable(t *testing.T) {
	edge := hopResult(521, "Cloudflare", "<html><title>example.co.uk | 521: Web server is down</title></html>", true)
	parking := hopResult(200, "", "<html><head><title>example.co.uk</title></head><body>This domain has been successfully registered for <p>example.co.uk</p></body></html>", false)
	parking.Hops[0].Detect.Server = "Forwarding"
	ip := "203.0.113.50"
	do := fakeDoer(map[string]*probe.RequestResult{"": edge, ip + ":443": refused(ip + ":443"), ip + ":80": parking})
	r := Analyse(context.Background(), do, Spec{Host: "example.co.uk", OriginIPs: []string{ip}})
	o := r.Origins[0]
	if o.Verdict != "reachable" {
		t.Fatalf("verdict = %q, want reachable; detail: %s", o.Verdict, o.Detail)
	}
	if !o.Reached || r.Exposed {
		t.Errorf("want reached=true exposed=false, got reached=%v exposed=%v", o.Reached, r.Exposed)
	}
	if o.Status != 200 || o.Server != "Forwarding" {
		t.Errorf("top-level response should describe :80, got status=%d server=%q", o.Status, o.Server)
	}
	if o.Ports[0].Reached || !o.Ports[1].Reached || !o.Ports[1].Parked || o.Ports[1].Title != "example.co.uk" {
		t.Errorf("per-port results wrong: %+v", o.Ports)
	}
	if strings.Contains(o.Detail, "(good)") || strings.Contains(o.Detail, "firewalled to Cloudflare") {
		t.Errorf("detail must not claim the origin is protected: %s", o.Detail)
	}
	if !strings.Contains(o.Detail, "connection refused") || !strings.Contains(o.Detail, "parking") {
		t.Errorf("detail should explain :443 refused and the parking page: %s", o.Detail)
	}
	if hasFlag(r, "ok") {
		t.Errorf("no 'ok' flag when an IP answers directly: %+v", r.Flags)
	}
	if !hasFlag(r, "warn") {
		t.Errorf("want a warn flag for the reachable IP / edge 521: %+v", r.Flags)
	}
	if c := r.Counts(); c.Reachable != 1 || c.Unreachable != 0 || c.Tested != 1 {
		t.Errorf("counts = %+v", c)
	}
}

func TestAnalyseHTTPServesSiteIsExposed(t *testing.T) {
	body := "<html>hello world this is the site</html>"
	edge := hopResult(200, "Cloudflare", body, true)
	ip := "203.0.113.20"
	do := fakeDoer(map[string]*probe.RequestResult{"": edge, ip + ":443": refused(ip + ":443"), ip + ":80": hopResult(200, "", body, false)})
	r := Analyse(context.Background(), do, Spec{Host: "www.example.com", OriginIPs: []string{ip}})
	if !r.Exposed || r.Origins[0].Verdict != "exposed" {
		t.Errorf("origin serving the site over plain HTTP :80 should be exposed, got %q", r.Origins[0].Verdict)
	}
}

func TestAnalyseBothPortsRefusedIsUnreachable(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "the real site body", true)
	ip := "203.0.113.30"
	do := fakeDoer(map[string]*probe.RequestResult{"": edge, ip + ":443": refused(ip + ":443"), ip + ":80": refused(ip + ":80")})
	r := Analyse(context.Background(), do, Spec{Host: "www.example.com", OriginIPs: []string{ip}})
	o := r.Origins[0]
	if o.Verdict != "unreachable" || o.Reached || r.Exposed {
		t.Fatalf("both ports refused should be unreachable, got %+v", o)
	}
	if strings.Contains(o.Detail, "(good)") || strings.Contains(o.Detail, "firewalled to Cloudflare") {
		t.Errorf("refused from here doesn't prove an allow-list: %s", o.Detail)
	}
	if !strings.Contains(o.Detail, ":443") || !strings.Contains(o.Detail, ":80") {
		t.Errorf("detail should name both ports: %s", o.Detail)
	}
	if o.TLSError != "" {
		t.Errorf("a refused connection is not a TLS error: %q", o.TLSError)
	}
	if !hasFlag(r, "ok") {
		t.Errorf("want the ok flag when nothing answered: %+v", r.Flags)
	}
}

func TestAnalyse443InconclusiveMentions80(t *testing.T) {
	edge := hopResult(200, "Cloudflare", "the real site body", true)
	ip := "203.0.113.40"
	redirect := hopResult(301, "", "moved", false)
	redirect.Hops[0].Location = "https://www.example.com/"
	do := fakeDoer(map[string]*probe.RequestResult{"": edge, ip + ":443": hopResult(404, "", "default vhost", false), ip + ":80": redirect})
	r := Analyse(context.Background(), do, Spec{Host: "www.example.com", OriginIPs: []string{ip}})
	o := r.Origins[0]
	if o.Verdict != "inconclusive" || o.Status != 404 {
		t.Fatalf("443 answering with other content should stay inconclusive (status from :443), got %q %d", o.Verdict, o.Status)
	}
	if !strings.Contains(o.Detail, ":80 also answers") || !o.Ports[1].Reached || o.Ports[1].Location == "" {
		t.Errorf(":80 answer should be reported: %s / %+v", o.Detail, o.Ports[1])
	}
}

func TestPageTitle(t *testing.T) {
	h := &probe.Hop{BodyIsText: true, Body: "<HTML><Title lang=en>\n  Hello   World </TITLE></HTML>"}
	if got := pageTitle(h); got != "Hello World" {
		t.Errorf("pageTitle = %q", got)
	}
}
