package diagnose

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

const testHost = "origin.test"

// edgeResult is a canned Cloudflare edge response.
func edgeResult(status int, code string) *probe.RequestResult {
	d := probe.Detection{CDN: "Cloudflare", RayID: "8f1a2b3c4d5e6f70-LHR", Colo: "LHR"}
	if code != "" {
		d.Block = &probe.BlockInfo{Blocked: true, Vendor: "Cloudflare", Kind: "Origin error", Code: code, Source: "edge", Detail: probe.CFErrorText(code)}
	}
	return &probe.RequestResult{Hops: []probe.Hop{{Status: status, RemoteIsCF: true, Detect: d}}}
}

// testEnv sends edge requests (no pinned IP) to a canned result and real
// pinned requests to the local test servers.
func testEnv(edge *probe.RequestResult, ca *testCA, originCA *testCA) Env {
	env := Env{Request: func(ctx context.Context, s probe.RequestSpec) *probe.RequestResult {
		if s.ResolveIP == "" {
			return edge
		}
		return probe.Do(ctx, s)
	}}
	if ca != nil {
		env.Roots = ca.pool()
	}
	if originCA != nil {
		env.OriginCA = originCA.pool()
	}
	return env
}

func port(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

func tlsServer(t *testing.T, cert tls.Certificate, h http.Handler, mutate func(*tls.Config)) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the TCP checks connect and hang up
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if mutate != nil {
		mutate(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func httpServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// closedPort returns a local port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html><title>site</title>hello</html>")) })

func run(t *testing.T, env Env, spec Spec, zone *ZoneInfo) *Result {
	t.Helper()
	spec.Host = testHost
	if spec.TimeoutMs == 0 {
		spec.TimeoutMs = 5000
	}
	if spec.SlowMs == 0 {
		spec.SlowMs = 5000
	}
	n, err := Normalize(spec)
	if err != nil {
		t.Fatal(err)
	}
	r := Run(context.Background(), env, Input{Spec: n, Zone: zone, Targets: []Target{{IP: "127.0.0.1", Source: "test"}}})
	if len(r.Origins) != 1 {
		t.Fatalf("want 1 origin, got %d", len(r.Origins))
	}
	return r
}

func mode(r *Result, m string) ModePrediction {
	for _, p := range r.Modes {
		if p.Mode == m {
			return p
		}
	}
	return ModePrediction{}
}

// findVerdict returns the first verdict about an origin IP with code.
func findVerdict(r *Result, code string) *Verdict {
	for i := range r.Verdicts {
		if r.Verdicts[i].Code == code && r.Verdicts[i].IP != "" {
			return &r.Verdicts[i]
		}
	}
	return nil
}

// generalVerdict returns the first verdict with code that isn't about one IP.
func generalVerdict(r *Result, code string) *Verdict {
	for i := range r.Verdicts {
		if r.Verdicts[i].Code == code && r.Verdicts[i].IP == "" {
			return &r.Verdicts[i]
		}
	}
	return nil
}

func expectModes(t *testing.T, r *Result, want map[string]string) {
	t.Helper()
	for m, w := range want {
		got := mode(r, m)
		parts := strings.SplitN(w, " ", 2)
		if got.Works != parts[0] || (len(parts) == 2 && got.Code != parts[1]) {
			t.Errorf("%s: works=%s code=%s (%s), want %s", m, got.Works, got.Code, got.Reason, w)
		}
	}
}

func TestRunOriginScenarios(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	ca := newCA(t, pkix.Name{CommonName: "Rayscope Test Root"})
	oca := newCA(t, pkix.Name{Organization: []string{"CloudFlare, Inc."}, OrganizationalUnit: []string{"CloudFlare Origin SSL Certificate Authority"}})
	plain := httpServer(t, okHandler)
	redirect := httpServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+testHost+"/", http.StatusMovedPermanently)
	}))

	tests := []struct {
		name     string
		cert     tls.Certificate
		httpPort int // 0 = the plain server
		mode     string
		edge     *probe.RequestResult
		want     map[string]string
		verdict  string // a verdict code that must be present
		level    string // its level
	}{
		{name: "valid public cert, all modes work", cert: chained(t, ca, []string{testHost}, now.Add(-day), now.Add(90*day)), mode: "strict", edge: edgeResult(200, ""),
			want: map[string]string{"off": "yes", "flexible": "yes", "full": "yes", "strict": "yes", "origin_pull": "yes"}},
		{name: "self-signed: Full works, strict 526", cert: leaf(t, nil, []string{testHost}, now.Add(-day), now.Add(90*day)), mode: "strict", edge: edgeResult(526, "526"),
			want: map[string]string{"full": "yes", "strict": "no 526", "origin_pull": "no 526"}, verdict: "526", level: "bad"},
		{name: "expired cert", cert: leaf(t, ca, []string{testHost}, now.Add(-90*day), now.Add(-3*day)), mode: "full", edge: edgeResult(200, ""),
			want: map[string]string{"full": "yes", "strict": "no 526"}, verdict: "526", level: "info"},
		{name: "wrong host", cert: leaf(t, ca, []string{"other.test"}, now.Add(-day), now.Add(90*day)), mode: "", edge: edgeResult(526, "526"),
			want: map[string]string{"full": "yes", "strict": "no 526"}, verdict: "526", level: "bad"},
		{name: "expires in 5 days under strict", cert: chained(t, ca, []string{testHost}, now.Add(-80*day), now.Add(5*day+time.Hour)), mode: "strict", edge: edgeResult(200, ""),
			want: map[string]string{"full": "yes", "strict": "risk 526"}, verdict: "526", level: "warn"},
		{name: "Cloudflare Origin CA cert", cert: leaf(t, oca, []string{testHost}, now.Add(-day), now.Add(5000*day)), mode: "strict", edge: edgeResult(200, ""),
			want: map[string]string{"strict": "yes", "full": "yes"}},
		{name: "HTTP redirects to HTTPS: Flexible loops", cert: leaf(t, ca, []string{testHost}, now.Add(-day), now.Add(90*day)), httpPort: port(t, redirect.URL), mode: "flexible", edge: edgeResult(200, ""),
			want: map[string]string{"flexible": "no loop", "off": "no loop", "full": "yes"}, verdict: "loop", level: "warn"},
		{name: "HTTP port closed: Flexible 521", cert: leaf(t, ca, []string{testHost}, now.Add(-day), now.Add(90*day)), httpPort: closedPort(t), mode: "flexible", edge: edgeResult(521, "521"),
			want: map[string]string{"flexible": "no 521", "full": "yes"}, verdict: "521", level: "bad"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := tlsServer(t, tt.cert, okHandler, nil)
			hp := tt.httpPort
			if hp == 0 {
				hp = port(t, plain.URL)
			}
			r := run(t, testEnv(tt.edge, ca, oca), Spec{HTTPSPort: port(t, srv.URL), HTTPPort: hp, SSLMode: tt.mode}, nil)
			o := r.Origins[0]
			if !o.TCP[0].Open() || o.TLS == nil || !o.TLS.OK {
				t.Fatalf("TLS path should work: tcp=%+v tls=%+v", o.TCP, o.TLS)
			}
			expectModes(t, r, tt.want)
			if tt.verdict != "" {
				v := findVerdict(r, tt.verdict)
				switch {
				case v == nil:
					t.Errorf("no %s verdict in %+v", tt.verdict, r.Verdicts)
				case v.Level != tt.level:
					t.Errorf("%s verdict level %s, want %s (%s)", tt.verdict, v.Level, tt.level, v.Title)
				}
			}
			if r.Edge == nil || r.Edge.RayID == "" {
				t.Errorf("edge not captured: %+v", r.Edge)
			}
		})
	}
}

func TestRunRefusedHTTPSPort(t *testing.T) {
	plain := httpServer(t, okHandler)
	r := run(t, testEnv(edgeResult(521, "521"), nil, nil), Spec{HTTPSPort: closedPort(t), HTTPPort: port(t, plain.URL), SSLMode: "full"}, nil)
	o := r.Origins[0]
	if o.TCP[0].State != "refused" {
		t.Fatalf("HTTPS port state %q, want refused (%s)", o.TCP[0].State, o.TCP[0].Error)
	}
	if o.TLS != nil {
		t.Error("TLS should not be attempted on a refused port")
	}
	expectModes(t, r, map[string]string{"full": "no 521", "strict": "no 521", "flexible": "yes"})
	if v := findVerdict(r, "521"); v == nil || v.Level != "bad" {
		t.Fatalf("want a bad 521 verdict, got %+v", r.Verdicts)
	}
	if r.Verdicts[0].Code != "521" || r.Verdicts[0].IP != "" || !strings.Contains(r.Verdicts[0].Title, "Edge returns 521") {
		t.Errorf("first verdict should be the edge's 521, got %+v", r.Verdicts[0])
	}
	if r.Status() != "bad" {
		t.Errorf("status %s, want bad", r.Status())
	}
	if !strings.Contains(r.Summary(), "Full: 521") {
		t.Errorf("summary %q should name the predicted 521", r.Summary())
	}
}

func TestRunRefusedWhileEdgeHealthy(t *testing.T) {
	plain := httpServer(t, okHandler)
	r := run(t, testEnv(edgeResult(200, ""), nil, nil), Spec{HTTPSPort: closedPort(t), HTTPPort: port(t, plain.URL), SSLMode: "full"}, nil)
	// A refusal from here while Cloudflare is served fine is likely a
	// firewall that only admits Cloudflare — not a confirmed 521.
	expectModes(t, r, map[string]string{"full": "unknown 521"})
	if v := findVerdict(r, "521"); v == nil || v.Level != "warn" {
		t.Fatalf("want a warn 521 verdict, got %+v", v)
	}
}

func TestRunTLSHandshakeFails(t *testing.T) {
	// A plain-HTTP listener on the HTTPS port: TCP opens, TLS fails → 525.
	plain := httpServer(t, okHandler)
	r := run(t, testEnv(edgeResult(525, "525"), nil, nil), Spec{HTTPSPort: port(t, plain.URL), HTTPPort: port(t, plain.URL)}, nil)
	o := r.Origins[0]
	if o.TLS == nil || o.TLS.OK || o.TLS.Error == "" {
		t.Fatalf("want a failed handshake, got %+v", o.TLS)
	}
	expectModes(t, r, map[string]string{"full": "no 525", "strict": "no 525", "flexible": "yes"})
	v := findVerdict(r, "525")
	if v == nil || v.Level != "bad" {
		t.Fatalf("unknown mode + edge 525 should give a bad 525 verdict, got %+v", v)
	}
	if sum := generalVerdict(r, "mode"); sum == nil || !strings.Contains(sum.Detail, "Full or Full (strict)") {
		t.Errorf("mode summary should infer Full / Full (strict) from the edge's 525: %+v", sum)
	}
}

func TestRunClientCertRequired(t *testing.T) {
	ca := newCA(t, pkix.Name{CommonName: "Rayscope Test Root"})
	cert := leaf(t, ca, []string{testHost}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	plain := httpServer(t, okHandler)
	on, off := true, false
	for _, tt := range []struct {
		name string
		aop  *bool
		want string
	}{
		{"AOP on", &on, "unknown mtls"},
		{"AOP off", &off, "no 525"},
		{"AOP unknown", nil, "unknown mtls"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := tlsServer(t, cert, okHandler, func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert })
			r := run(t, testEnv(edgeResult(200, ""), ca, nil), Spec{HTTPSPort: port(t, srv.URL), HTTPPort: port(t, plain.URL), SSLMode: "strict"},
				&ZoneInfo{Name: "test", SSL: "strict", AOP: tt.aop})
			if o := r.Origins[0]; o.TLS == nil || !o.TLS.ClientCertRequired {
				t.Fatalf("client certificate requirement not detected: tls=%+v https=%+v", o.TLS, o.HTTPS)
			}
			expectModes(t, r, map[string]string{"strict": tt.want, "full": tt.want, "flexible": "yes"})
		})
	}
}

func TestRunSlowOriginHitsCap(t *testing.T) {
	ca := newCA(t, pkix.Name{CommonName: "Rayscope Test Root"})
	cert := leaf(t, ca, []string{testHost}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		w.Write([]byte("late"))
	})
	srv := tlsServer(t, cert, slow, nil)
	plain := httpServer(t, okHandler)
	r := run(t, testEnv(edgeResult(200, ""), ca, nil), Spec{HTTPSPort: port(t, srv.URL), HTTPPort: port(t, plain.URL), SSLMode: "full", SlowMs: 600}, nil)
	h := r.Origins[0].HTTPS
	if h == nil || !h.TimedOut {
		t.Fatalf("HTTPS GET should time out at the cap: %+v", h)
	}
	expectModes(t, r, map[string]string{"full": "risk 524", "flexible": "yes"})
	if v := findVerdict(r, "524"); v == nil || v.Level != "warn" {
		t.Fatalf("want a warn 524 verdict, got %+v", v)
	}
}

func TestRunMeasuresTTFB(t *testing.T) {
	ca := newCA(t, pkix.Name{CommonName: "Rayscope Test Root"})
	cert := leaf(t, ca, []string{testHost}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	srv := tlsServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.Write([]byte("ok"))
	}), nil)
	plain := httpServer(t, okHandler)
	r := run(t, testEnv(edgeResult(200, ""), ca, nil), Spec{HTTPSPort: port(t, srv.URL), HTTPPort: port(t, plain.URL), SSLMode: "full"}, nil)
	h := r.Origins[0].HTTPS
	if !h.Answered() || h.TTFBMs < 200 {
		t.Fatalf("TTFB %.0f ms, want >= 200 ms (%+v)", h.TTFBMs, h)
	}
	expectModes(t, r, map[string]string{"full": "yes"})
}

func TestRunTimeoutViaFakeDial(t *testing.T) {
	env := testEnv(edgeResult(522, "522"), nil, nil)
	env.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
	}
	n, _ := Normalize(Spec{Host: testHost, SSLMode: "strict", TimeoutMs: 50})
	r := Run(context.Background(), env, Input{Spec: n, Targets: []Target{{IP: "198.51.100.7"}, {IP: "104.16.1.1"}}})
	if len(r.Origins) != 2 || !r.Origins[1].Cloudflare {
		t.Fatalf("second target is a Cloudflare IP and should be skipped: %+v", r.Origins)
	}
	o := r.Origins[0]
	if o.TCP[0].State != "timeout" || o.TCP[1].State != "timeout" {
		t.Fatalf("want timeouts, got %+v", o.TCP)
	}
	if !o.Private {
		t.Error("198.51.100.7 is a documentation address and should be flagged")
	}
	v := findVerdict(r, "522")
	if v == nil || v.Level != "bad" || !strings.Contains(v.Detail, "not proof of a 522") {
		t.Fatalf("timeout corroborated by the edge's 522 should be bad and keep the caveat: %+v", v)
	}
	if findVerdict(r, "cloudflare-ip") == nil {
		t.Error("want a verdict noting the skipped Cloudflare IP")
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "not from Cloudflare's network") {
		t.Error("the this-machine caveat should be in the notes")
	}
}

func TestRunNoOrigins(t *testing.T) {
	n, _ := Normalize(Spec{Host: "https://www.example.com/x"})
	r := Run(context.Background(), testEnv(edgeResult(526, "526"), nil, nil), Input{Spec: n})
	if r.Path != "/x" || r.Host != "www.example.com" {
		t.Errorf("host/path = %s %s", r.Host, r.Path)
	}
	v := generalVerdict(r, "no-origin")
	if v == nil || !strings.Contains(v.Detail, "Full (strict) or Strict") {
		t.Fatalf("want a no-origin verdict that infers strict from the 526: %+v", r.Verdicts)
	}
	for _, m := range r.Modes {
		if m.Works != "unknown" {
			t.Errorf("%s should be unknown with no origin, got %s", m.Mode, m.Works)
		}
	}
	if !strings.Contains(r.Summary(), "no origin IP tested") {
		t.Errorf("summary %q", r.Summary())
	}
}
