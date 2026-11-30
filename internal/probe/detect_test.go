package probe

import (
	"encoding/binary"
	"strings"
	"testing"
)

func hs(kv ...string) []Header {
	var out []Header
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, Header{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

func TestDetectCloudflare(t *testing.T) {
	d := Detect(200, hs("server", "cloudflare", "cf-ray", "8d2f3a1b2c3d4e5f-LHR", "cf-cache-status", "HIT", "alt-svc", `h3=":443"`), "", "104.16.1.1")
	if d.CDN != "Cloudflare" || d.Colo != "LHR" || d.ColoName == "" || d.CacheStatus != "HIT" || d.RayID == "" {
		t.Fatalf("bad detection: %+v", d)
	}
	if d.Block != nil {
		t.Fatalf("unexpected block: %+v", d.Block)
	}
}

func TestDetectStackCloudflareInFrontOfVercel(t *testing.T) {
	d := Detect(200, hs("server", "cloudflare", "cf-ray", "abc-SIN", "x-vercel-id", "sin1::abc"), "", "")
	if d.CDN != "Cloudflare" || len(d.Stack) < 2 || d.Stack[1] != "Vercel" {
		t.Fatalf("stack: %+v", d.Stack)
	}
}

func TestBlockKinds(t *testing.T) {
	cf := func(kv ...string) []Header {
		return append(hs("server", "cloudflare", "cf-ray", "x-LHR"), hs(kv...)...)
	}
	cases := []struct {
		name   string
		status int
		h      []Header
		body   string
		kind   string
		code   string
		source string
	}{
		{"managed challenge header", 403, cf("cf-mitigated", "challenge"), "<html>...</html>", "Challenge (challenge)", "", "edge"},
		{"challenge page", 403, cf(), "<html><head><title>Just a moment...</title></head></html>", "Challenge page", "", "edge"},
		{"1020 plain", 403, cf(), "error code: 1020", "Access denied", "1020", "edge"},
		{"waf block page", 403, cf(), `<title>Attention Required! | Cloudflare</title><div id="cf-error-details">Sorry, you have been blocked</div>`, "Block page", "", "edge"},
		{"rate limit", 429, cf(), "error code: 1015", "Rate limited", "1015", "edge"},
		{"origin 522", 522, cf(), `<title>www.example.com | 522: Connection timed out</title><div id="cf-error-details">`, "Origin error", "522", "edge"},
		{"origin 403 through CF", 403, cf(), "<h1>Forbidden</h1> nginx", "403 from origin", "", "origin"},
		{"cloudfront waf", 403, hs("x-cache", "Error from cloudfront", "via", "1.1 abc.cloudfront.net (CloudFront)", "x-amz-cf-pop", "LHR50-P1"), "<H2>Request blocked.</H2>", "Request blocked", "", "edge"},
		{"vercel", 403, hs("server", "Vercel", "x-vercel-mitigated", "deny"), "", "Firewall deny", "", "edge"},
		// DataDome behind Cloudflare, with Cloudflare's JS Detections script injected.
		{"datadome behind cloudflare", 403, cf("x-datadome", "protected", "x-dd-b", "2", "set-cookie", "datadome=abc; Path=/"),
			`<html><title>example.com</title><script>var dd={'host':'geo.captcha-delivery.com'}</script><script>var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=x'</script></html>`,
			"Bot challenge (captcha)", "", "edge"},
		// Origin 403 page that only carries the injected JSD script must not look like a challenge.
		{"origin 403 with JSD script", 403, cf(), `<h1>Forbidden</h1><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>`, "403 from origin", "", "origin"},
		{"real challenge orchestrator", 403, cf(), `<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=x"></script>`, "Challenge page", "", "edge"},
		// Real response to GPTBot/ClaudeBot on a zone whose origin refuses connections (other UAs got 521),
		// so provably edge-generated: Block AI Bots / AI Crawl Control or a WAF Block rule, plain-text variant.
		{"cf plain-text block", 403, cf("content-type", "text/plain", "content-length", "25", "x-frame-options", "SAMEORIGIN",
			"referrer-policy", "same-origin", "cache-control", "private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0",
			"expires", "Thu, 01 Jan 1970 00:00:01 GMT"), "Your request was blocked.", "Blocked (WAF / AI bot rule)", "", "edge"},
		{"cf plain-text block, charset + newline", 403, cf("content-type", "text/plain; charset=UTF-8"), "Your request was blocked.\n", "Blocked (WAF / AI bot rule)", "", "edge"},
		{"521 plain", 521, cf("content-type", "text/plain"), "error code: 521\n", "Origin error", "521", "edge"},
		{"1020 plain newline", 403, cf("content-type", "text/plain"), "error code: 1020\n", "Access denied", "1020", "edge"},
		// Origin's own short text/plain 403s must stay "from origin".
		{"origin text/plain 403", 403, cf("content-type", "text/plain"), "Forbidden", "403 from origin", "", "origin"},
		{"origin text/plain 403 similar wording", 403, cf("content-type", "text/plain"), "Your request was blocked. Contact support.", "403 from origin", "", "origin"},
		{"origin html 403 with block wording", 403, cf("content-type", "text/html"), "<p>Your request was blocked.</p>", "403 from origin", "", "origin"},
		{"block wording without server: cloudflare", 403, hs("cf-ray", "x-LHR", "content-type", "text/plain"), "Your request was blocked.", "403 from origin", "", "origin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Detect(c.status, c.h, c.body, "")
			b := d.Block
			if b == nil || !b.Blocked {
				t.Fatalf("expected block, got %+v (cdn %s)", b, d.CDN)
			}
			if b.Kind != c.kind || b.Code != c.code || b.Source != c.source {
				t.Fatalf("got kind=%q code=%q source=%q", b.Kind, b.Code, b.Source)
			}
		})
	}
}

func TestCFPlainTextBlockVendorDetail(t *testing.T) {
	d := Detect(403, hs("server", "cloudflare", "cf-ray", "9a1b2c3d4e5f6071-LHR", "content-type", "text/plain"), "Your request was blocked.", "")
	b := d.Block
	if b == nil || b.Vendor != "Cloudflare" || b.Source != "edge" {
		t.Fatalf("block: %+v", b)
	}
	for _, want := range []string{"Block AI Bots", "AI Crawl Control", "WAF custom rule", "Security Events", "9a1b2c3d4e5f6071-LHR"} {
		if !strings.Contains(b.Detail, want) {
			t.Errorf("detail missing %q: %s", want, b.Detail)
		}
	}
}

func TestDataDomeInStack(t *testing.T) {
	d := Detect(403, hs("server", "cloudflare", "cf-ray", "x-LHR", "x-datadome", "protected"), "captcha-delivery.com", "")
	if d.CDN != "Cloudflare" || len(d.Stack) < 2 || d.Stack[1] != "DataDome" || d.Block.Vendor != "DataDome" {
		t.Fatalf("cdn=%s stack=%v block=%+v", d.CDN, d.Stack, d.Block)
	}
}

func TestJSDOnNormalPageNotBlocked(t *testing.T) {
	d := Detect(200, hs("server", "cloudflare", "cf-ray", "x-LHR"), `<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>`, "")
	if d.Block != nil {
		t.Fatalf("unexpected block %+v", d.Block)
	}
}

func TestIsCloudflareIP(t *testing.T) {
	for ip, want := range map[string]bool{"104.16.132.229": true, "172.67.1.1": true, "2606:4700::6810:7c60": true, "8.8.8.8": false, "[2606:4700::1]": true, "::ffff:104.16.0.1": true} {
		if got := IsCloudflareIP(ip); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestDNSWireRoundTrip(t *testing.T) {
	q, id, err := buildQuery("www.example.com", 65)
	if err != nil {
		t.Fatal(err)
	}
	// Craft a response: header + question copied from q (minus OPT) + one HTTPS answer using a name pointer.
	qEnd := 12 + len("\x03www\x07example\x03com\x00") + 4
	msg := append([]byte{}, q[:qEnd]...)
	binary.BigEndian.PutUint16(msg[2:], 0x8180) // response, RD, RA
	binary.BigEndian.PutUint16(msg[6:], 1)      // ANCOUNT
	binary.BigEndian.PutUint16(msg[10:], 0)     // ARCOUNT
	rdata := []byte{0, 1, 0}                    // priority 1, target "."
	alpn := []byte{2, 'h', '3', 2, 'h', '2'}
	rdata = binary.BigEndian.AppendUint16(rdata, 1)
	rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(alpn)))
	rdata = append(rdata, alpn...)
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = append(rdata, 104, 16, 1, 1)
	ans := []byte{0xC0, 12} // pointer to question name
	ans = binary.BigEndian.AppendUint16(ans, 65)
	ans = binary.BigEndian.AppendUint16(ans, 1)
	ans = binary.BigEndian.AppendUint32(ans, 300)
	ans = binary.BigEndian.AppendUint16(ans, uint16(len(rdata)))
	ans = append(ans, rdata...)
	msg = append(msg, ans...)

	rcode, tc, rrs, err := parseResponse(msg, id)
	if err != nil || rcode != 0 || tc || len(rrs) != 1 {
		t.Fatalf("parse: rcode=%d tc=%v n=%d err=%v", rcode, tc, len(rrs), err)
	}
	if rrs[0].name != "www.example.com" || rrs[0].ttl != 300 {
		t.Fatalf("rr: %+v", rrs[0])
	}
	got := formatRData(msg, rrs[0])
	if !strings.Contains(got, "alpn=h3,h2") || !strings.Contains(got, "ipv4hint=104.16.1.1") {
		t.Fatalf("svcb: %s", got)
	}
}
