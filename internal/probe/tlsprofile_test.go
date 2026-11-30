package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// helloServer is a local HTTPS server (HTTP/2 enabled) that records the
// ClientHellos it receives, parsed by crypto/tls.
type helloServer struct {
	*httptest.Server
	port   string
	mu     sync.Mutex
	hellos []*tls.ClientHelloInfo
	protos []string
}

func newHelloServer(t *testing.T) *helloServer {
	hs := &helloServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hs.mu.Lock()
		hs.protos = append(hs.protos, r.Proto)
		hs.mu.Unlock()
		fmt.Fprintf(w, "hello %s", r.Proto)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.test:"+hs.port+"/", http.StatusFound)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			hs.mu.Lock()
			hs.hellos = append(hs.hellos, chi)
			hs.mu.Unlock()
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	hs.Server = srv
	_, hs.port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return hs
}

func (hs *helloServer) url(host, path string) string { return "https://" + host + ":" + hs.port + path }

func (hs *helloServer) lastHello() *tls.ClientHelloInfo {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if len(hs.hellos) == 0 {
		return nil
	}
	return hs.hellos[len(hs.hellos)-1]
}

func (hs *helloServer) helloCount() int {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return len(hs.hellos)
}

// allowZone authorises hosts in zone, like the service gate does.
func allowZone(zone string) context.Context {
	return WithTLSProfileAuthoriser(context.Background(), func(host string) error {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return nil
		}
		return fmt.Errorf("%s is out of scope", host)
	})
}

func TestBrowserProfilesOverHTTP2AndHTTP1(t *testing.T) {
	hs := newHelloServer(t)
	ctx := allowZone("ja4.test")
	cases := []struct {
		profile, version string
		proto, alpn      string
		h2fp             []string // substrings of the captured HTTP/2 fingerprint
	}{
		{"chrome", "auto", "HTTP/2.0", "h2", []string{"1:65536", "2:0", "4:6291456", "6:262144", "|15663105|0|"}},
		{"chrome", "2", "HTTP/2.0", "h2", nil},
		{"chrome", "1.1", "HTTP/1.1", "h1", nil},
		{"firefox", "auto", "HTTP/2.0", "h2", []string{"1:65536", "4:131072", "|12517377|"}},
		{"safari", "auto", "HTTP/2.0", "h2", []string{"4:4194304", "|10485760|"}},
		{"ios", "auto", "HTTP/2.0", "h2", nil},
		{"edge", "auto", "HTTP/2.0", "h2", nil},
		{"go", "auto", "HTTP/2.0", "h2", nil},
		{"go", "1.1", "HTTP/1.1", "h1", nil},
	}
	for _, c := range cases {
		t.Run(c.profile+"/"+c.version, func(t *testing.T) {
			res := Do(ctx, RequestSpec{URL: hs.url("www.ja4.test", "/"), ResolveIP: "127.0.0.1", Insecure: true,
				TLSProfile: c.profile, HTTPVersion: c.version, TimeoutMs: 5000})
			hop := res.Final()
			if res.Error != "" || hop == nil {
				t.Fatalf("error: %s", res.Error)
			}
			if hop.Status != 200 || hop.Proto != c.proto || hop.Body != "hello "+c.proto {
				t.Fatalf("status %d proto %s body %q", hop.Status, hop.Proto, hop.Body)
			}
			if hop.TLS == nil || hop.TLS.Client == nil {
				t.Fatalf("no TLS summary / client fingerprint: %+v", hop.TLS)
			}
			if hop.TLS.Version != "TLS 1.3" || hop.TLS.KeyExchange == "" || len(hop.TLS.Chain) == 0 || hop.TLS.ServerName != "www.ja4.test" {
				t.Errorf("TLS summary %+v", hop.TLS)
			}
			fp := hop.TLS.Client
			t.Logf("%s: JA4 %s · JA3 %s · h2 %q · kex %s · %s", fp.Library, fp.JA4, fp.JA3Hash, fp.HTTP2, hop.TLS.KeyExchange, hop.TLS.Cipher)
			if fp.Profile != c.profile {
				t.Errorf("profile %s, want %s", fp.Profile, c.profile)
			}
			want := ja4FromInfo(hs.lastHello(), 't')
			if fp.JA4 != want {
				t.Errorf("JA4 %s; the server parsed %s", fp.JA4, want)
			}
			if a := strings.SplitN(fp.JA4, "_", 2)[0]; !strings.HasPrefix(a, "t13d") || !strings.HasSuffix(a, c.alpn) {
				t.Errorf("JA4 %s: want t13d…%s", fp.JA4, c.alpn)
			}
			if fp.JA3 == "" || len(fp.JA3Hash) != 32 {
				t.Errorf("JA3 %q %q", fp.JA3, fp.JA3Hash)
			}
			for _, s := range c.h2fp {
				if !strings.Contains(fp.HTTP2, s) {
					t.Errorf("HTTP/2 fingerprint %q missing %q", fp.HTTP2, s)
				}
			}
			if tm := hop.Timing; tm.TLSMs <= 0 || tm.FirstByteMs <= 0 || tm.TotalMs < tm.FirstByteMs { // loopback connects can round to 0
				t.Errorf("timings %+v", tm)
			}
			if c.h2fp != nil && !strings.HasSuffix(fp.HTTP2, "|a,m,p,s") {
				t.Errorf("HTTP/2 fingerprint %q: x/net sends :authority,:method,:path,:scheme", fp.HTTP2)
			}
		})
	}
}

// Browser profiles must look different from Go's own ClientHello.
func TestBrowserProfileChangesJA4(t *testing.T) {
	hs := newHelloServer(t)
	ctx := allowZone("ja4.test")
	ja4 := map[string]string{}
	for _, p := range []string{"go", "chrome", "firefox"} {
		res := Do(ctx, RequestSpec{URL: hs.url("ja4.test", "/"), ResolveIP: "127.0.0.1", Insecure: true, TLSProfile: p})
		if h := res.Final(); h != nil && h.TLS != nil && h.TLS.Client != nil {
			ja4[p] = h.TLS.Client.JA4
		}
	}
	if len(ja4) != 3 || ja4["go"] == ja4["chrome"] || ja4["chrome"] == ja4["firefox"] {
		t.Errorf("JA4s should all differ: %v", ja4)
	}
}

func TestBrowserProfileRedirectReusesConnection(t *testing.T) {
	hs := newHelloServer(t)
	res := Do(allowZone("ja4.test"), RequestSpec{URL: hs.url("www.ja4.test", "/redirect"), ResolveIP: "127.0.0.1", Insecure: true,
		TLSProfile: "chrome", FollowRedirects: true})
	if res.Error != "" || len(res.Hops) != 2 {
		t.Fatalf("error %q, %d hops", res.Error, len(res.Hops))
	}
	h1, h2 := res.Hops[0], res.Hops[1]
	if h2.Status != 200 || !h2.ConnReused {
		t.Errorf("second hop: status %d reused %v", h2.Status, h2.ConnReused)
	}
	if h1.TLS == nil || h2.TLS == nil || h1.TLS.Client == nil || h2.TLS.Client == nil || h1.TLS.Client.JA4 != h2.TLS.Client.JA4 {
		t.Fatalf("both hops should carry the connection's fingerprint: %+v / %+v", h1.TLS, h2.TLS)
	}
	if hs.helloCount() != 1 {
		t.Errorf("%d handshakes, want 1", hs.helloCount())
	}
}

// A server that only speaks HTTP/1.1: the uTLS connection RoundTrip opened
// (offering h2 and http/1.1) is handed to the HTTP/1.1 transport and reused.
func TestBrowserProfileHTTP1OnlyServer(t *testing.T) {
	var hellos atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		fmt.Fprint(w, r.Proto)
	}))
	srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		hellos.Add(1)
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	url := "https://WWW.ja4.test:" + port + "/redirect"
	ctx := allowZone("ja4.test")

	res := Do(ctx, RequestSpec{URL: url, ResolveIP: "127.0.0.1", Insecure: true, TLSProfile: "chrome", FollowRedirects: true})
	if res.Error != "" || len(res.Hops) != 2 {
		t.Fatalf("error %q, %d hops", res.Error, len(res.Hops))
	}
	first, last := res.Hops[0], res.Hops[1]
	if last.Status != 200 || last.Proto != "HTTP/1.1" || last.Body != "HTTP/1.1" || !last.ConnReused {
		t.Errorf("final hop: %d %s %q reused=%v", last.Status, last.Proto, last.Body, last.ConnReused)
	}
	if n := hellos.Load(); n != 1 {
		t.Errorf("%d handshakes, want 1 (the first connection must be handed over and reused)", n)
	}
	for i, h := range res.Hops {
		if h.TLS == nil || h.TLS.Client == nil || h.TLS.ALPN != "http/1.1" || !strings.HasPrefix(h.TLS.Client.JA4, "t13d1516h2_") {
			t.Errorf("hop %d TLS %+v", i, h.TLS)
		}
	}
	if tm := first.Timing; tm.TLSMs <= 0 || tm.FirstByteMs <= 0 || tm.TotalMs < tm.FirstByteMs {
		t.Errorf("first hop timings %+v", tm)
	}

	// Offering only h2 to an HTTP/1.1 server: Go's server refuses the ALPN.
	res = Do(ctx, RequestSpec{URL: url, ResolveIP: "127.0.0.1", Insecure: true, TLSProfile: "chrome", HTTPVersion: "2"})
	if !strings.Contains(res.Error, "no application protocol") && !strings.Contains(res.Error, "did not negotiate HTTP/2") {
		t.Errorf("HTTP/2 only against an HTTP/1.1 server: %q", res.Error)
	}
}

// mTLS client certificates are passed through to uTLS.
func TestBrowserProfileClientCert(t *testing.T) {
	cert := selfSigned(t, "client.test")
	dir := t.TempDir()
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client cert", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for _, version := range []string{"auto", "1.1"} {
		res := Do(allowZone("ja4.test"), RequestSpec{URL: "https://www.ja4.test:" + port + "/", ResolveIP: "127.0.0.1", Insecure: true,
			TLSProfile: "chrome", HTTPVersion: version, ClientCert: certFile, ClientKey: keyFile})
		if hop := res.Final(); res.Error != "" || hop == nil || hop.Status != 200 || hop.Body != "client.test" {
			t.Errorf("%s: error %q hop %+v", version, res.Error, hop)
		}
	}
}

func TestBrowserProfileRefusedWithoutAuthorisation(t *testing.T) {
	hs := newHelloServer(t)
	for _, version := range []string{"auto", "1.1"} {
		res := Do(context.Background(), RequestSpec{URL: hs.url("www.ja4.test", "/"), ResolveIP: "127.0.0.1", Insecure: true,
			TLSProfile: "chrome", HTTPVersion: version})
		if !strings.Contains(res.Error, ErrBrowserTLSScope.Error()) {
			t.Errorf("%s: error %q, want the scope error", version, res.Error)
		}
	}
	// Out-of-scope host, SNI override and Host header are all checked.
	ctx := allowZone("ja4.test")
	for _, spec := range []RequestSpec{
		{URL: hs.url("www.not-ja4.test", "/")},
		{URL: hs.url("www.ja4.test", "/"), SNI: "evil.example"},
		{URL: hs.url("www.ja4.test", "/"), Headers: []Header{{Name: "Host", Value: "evil.example"}}},
	} {
		spec.ResolveIP, spec.Insecure, spec.TLSProfile = "127.0.0.1", true, "chrome"
		if res := Do(ctx, spec); !strings.Contains(res.Error, "out of scope") {
			t.Errorf("%+v: error %q", spec, res.Error)
		}
	}
	if n := hs.helloCount(); n != 0 {
		t.Errorf("%d ClientHellos reached the server; refused requests must not connect", n)
	}
	// A redirect to a host outside the scope stops at that hop.
	res := Do(ctx, RequestSpec{URL: hs.url("www.ja4.test", "/away"), ResolveIP: "127.0.0.1", Insecure: true, TLSProfile: "chrome", FollowRedirects: true})
	if len(res.Hops) != 2 || res.Hops[0].Status != 302 || !strings.Contains(res.Hops[1].Error, "other.test is out of scope") {
		t.Errorf("redirect: %d hops, error %q", len(res.Hops), res.Error)
	}
	// Go's own TLS needs no authorisation.
	if res := Do(context.Background(), RequestSpec{URL: hs.url("www.ja4.test", "/"), ResolveIP: "127.0.0.1", Insecure: true}); res.Error != "" {
		t.Errorf("go profile: %s", res.Error)
	}
}

func TestTLSProfileSpecErrors(t *testing.T) {
	ctx := allowZone("ja4.test")
	cases := []struct {
		spec RequestSpec
		want string
	}{
		{RequestSpec{URL: "https://www.ja4.test/", TLSProfile: "netscape"}, "unknown TLS profile"},
		{RequestSpec{URL: "https://www.ja4.test/", TLSProfile: "chrome", HTTPVersion: "3"}, "HTTP/3"},
		{RequestSpec{URL: "https://www.ja4.test/", TLSProfile: "chrome", Proxy: "http://127.0.0.1:9"}, "proxy"},
		{RequestSpec{URL: "https://www.ja4.test/", HTTPVersion: "h3", Proxy: "http://127.0.0.1:9"}, "proxy"},
	}
	for _, c := range cases {
		if res := Do(ctx, c.spec); !strings.Contains(res.Error, c.want) {
			t.Errorf("%+v: error %q, want %q", c.spec, res.Error, c.want)
		}
	}
	if !errors.Is(fmt.Errorf("wrapped: %w", ErrBrowserTLSScope), ErrBrowserTLSScope) {
		t.Error("ErrBrowserTLSScope should be matchable")
	}
}

func TestNormalizeTLSProfile(t *testing.T) {
	for in, want := range map[string]string{"": "", "go": "", "GO": "", "golang": "", " Chrome ": "chrome", "firefox": "firefox"} {
		if got := NormalizeTLSProfile(in); got != want {
			t.Errorf("NormalizeTLSProfile(%q) = %q, want %q", in, got, want)
		}
	}
	if TLSProfileKey("") != "go" || TLSProfileKey("Safari") != "safari" {
		t.Error("TLSProfileKey")
	}
	if Normalize(RequestSpec{URL: "x.test", HTTPVersion: "h3", TLSProfile: "Go"}).HTTPVersion != "3" {
		t.Error("h3 should normalise to 3")
	}
	if CanonicalHost("[2001:db8::1]:443") != "2001:db8::1" || CanonicalHost("WWW.Example.COM.:8443") != "www.example.com" {
		t.Error("CanonicalHost")
	}
}

func TestAkamaiH2(t *testing.T) {
	var b []byte
	b = append(b, h2Preface...)
	frame := func(typ, flags byte, sid uint32, p []byte) {
		b = append(b, byte(len(p)>>16), byte(len(p)>>8), byte(len(p)), typ, flags, byte(sid>>24), byte(sid>>16), byte(sid>>8), byte(sid))
		b = append(b, p...)
	}
	frame(0x4, 0, 0, []byte{0, 1, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0}) // HEADER_TABLE_SIZE 65536, ENABLE_PUSH 0
	frame(0x8, 0, 0, []byte{0, 0xef, 0, 1})                      // WINDOW_UPDATE 15663105
	if akamaiH2(b) != "" {
		t.Error("no HEADERS yet: fingerprint must be empty")
	}
	// HPACK static-table indexes: :method GET (2), :authority literal, :scheme https (7), :path / (4).
	hdr := []byte{0x82, 0x41, 0x01, 'a', 0x87, 0x84}
	frame(0x1, 0x4|0x1, 1, hdr)
	if got := akamaiH2(b); got != "1:65536;2:0|15663105|0|m,a,s,p" {
		t.Errorf("akamaiH2 = %q", got)
	}
}
