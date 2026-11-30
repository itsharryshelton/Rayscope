package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func selfSigned(t *testing.T, names ...string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type h3Server struct {
	port   string
	mu     sync.Mutex
	hellos []*tls.ClientHelloInfo
}

func (s *h3Server) last() *tls.ClientHelloInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hellos) == 0 {
		return nil
	}
	return s.hellos[len(s.hellos)-1]
}

// newH3Server starts a loopback HTTP/3 server with a self-signed cert.
func newH3Server(t *testing.T) *h3Server {
	hs := &h3Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		fmt.Fprintf(w, "hello %s %s", r.Proto, r.Host)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusFound) })
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t, "h3.test", "*.h3.test")},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			hs.mu.Lock()
			hs.hellos = append(hs.hellos, chi)
			hs.mu.Unlock()
			return nil, nil
		}}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{Handler: mux, TLSConfig: http3.ConfigureTLSConfig(cfg)}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() { _ = srv.Close(); _ = udp.Close() })
	_, hs.port, _ = net.SplitHostPort(udp.LocalAddr().String())
	return hs
}

func TestHTTP3Loopback(t *testing.T) {
	hs := newH3Server(t)
	res := Do(context.Background(), RequestSpec{URL: "https://www.h3.test:" + hs.port + "/redirect", ResolveIP: "127.0.0.1",
		Insecure: true, HTTPVersion: "3", FollowRedirects: true, TimeoutMs: 5000})
	if res.Error != "" || len(res.Hops) != 2 {
		t.Fatalf("error %q, %d hops", res.Error, len(res.Hops))
	}
	hop := res.Final()
	if hop.Status != 200 || hop.Proto != "HTTP/3" || !strings.HasPrefix(hop.Body, "hello HTTP/3") {
		t.Fatalf("status %d proto %q body %q", hop.Status, hop.Proto, hop.Body)
	}
	if !hop.ConnReused || res.Hops[0].ConnReused {
		t.Errorf("the redirect should reuse the QUIC connection: %v %v", res.Hops[0].ConnReused, hop.ConnReused)
	}
	first := res.Hops[0]
	if first.RemoteIP != "127.0.0.1" || first.ResolvedBy != "override (--resolve)" {
		t.Errorf("remote %s via %s", first.RemoteIP, first.ResolvedBy)
	}
	if first.Timing.ConnectMs <= 0 || first.Timing.TLSMs != 0 {
		t.Errorf("QUIC handshake should be reported as connect only: %+v", first.Timing)
	}
	tl := first.TLS
	if tl == nil || tl.ALPN != "h3" || tl.Version != "TLS 1.3" || tl.ServerName != "www.h3.test" || len(tl.Chain) == 0 {
		t.Fatalf("TLS %+v", tl)
	}
	if tl.Client == nil || tl.Client.JA4 != ja4FromInfo(hs.last(), 'q') || !strings.HasPrefix(tl.Client.JA4, "q13d") {
		t.Fatalf("QUIC JA4 %+v, the server parsed %s", tl.Client, ja4FromInfo(hs.last(), 'q'))
	}
	if a := strings.SplitN(tl.Client.JA4, "_", 2)[0]; !strings.HasSuffix(a, "h3") {
		t.Errorf("JA4 %s should carry ALPN h3", tl.Client.JA4)
	}
	t.Logf("QUIC JA4 %s (%s)", tl.Client.JA4, tl.Client.Library)
	if hop.TLS == nil || hop.TLS.Client == nil || hop.TLS.Client.JA4 != tl.Client.JA4 {
		t.Errorf("reused hop should carry the fingerprint: %+v", hop.TLS)
	}
	for _, f := range hop.Detect.Flags {
		if strings.Contains(f.Text, "try --http 3") {
			t.Errorf("HTTP/3 hop must not suggest HTTP/3: %v", f)
		}
	}
}

func TestHTTP3SNIOverride(t *testing.T) {
	hs := newH3Server(t)
	res := Do(context.Background(), RequestSpec{URL: "https://www.h3.test:" + hs.port + "/", ResolveIP: "127.0.0.1",
		SNI: "other.h3.test", Insecure: true, HTTPVersion: "3", TimeoutMs: 5000})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if chi := hs.last(); chi == nil || chi.ServerName != "other.h3.test" {
		t.Fatalf("server saw SNI %+v", chi)
	}
	if hop := res.Final(); !strings.Contains(hop.Body, "www.h3.test") {
		t.Errorf("Host should stay the URL host: %q", hop.Body)
	}
}

// A UDP socket that never answers looks like UDP 443 being dropped.
func TestHTTP3Blocked(t *testing.T) {
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	_, port, _ := net.SplitHostPort(sink.LocalAddr().String())
	start := time.Now()
	res := Do(context.Background(), RequestSpec{URL: "https://blocked.test:" + port + "/", ResolveIP: "127.0.0.1", HTTPVersion: "3", TimeoutMs: 1500})
	if !strings.Contains(res.Error, "QUIC handshake timed out — UDP 443 blocked?") {
		t.Fatalf("error %q", res.Error)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Errorf("took %s", d)
	}
	if hop := res.Final(); hop == nil || hop.TLS == nil || hop.TLS.Client == nil || !strings.HasPrefix(hop.TLS.Client.JA4, "q13d") {
		t.Errorf("the Initial was sent, so its JA4 should still be reported: %+v", hop)
	}
}

func TestHTTP3Flags(t *testing.T) {
	alt := []Header{{Name: "alt-svc", Value: `h3=":443"; ma=86400`}}
	cases := []struct {
		hop  Hop
		want bool
	}{
		{Hop{Status: 200, Proto: "HTTP/2.0", Headers: alt}, true},
		{Hop{Status: 200, Proto: "HTTP/1.1", Headers: alt}, true},
		{Hop{Status: 200, Proto: "HTTP/3", Headers: alt}, false},
		{Hop{Status: 200, Proto: "HTTP/2.0"}, false},
		{Hop{Status: 0, Headers: alt}, false},
	}
	for _, c := range cases {
		got := len(http3Flags(&c.hop)) > 0
		if got != c.want {
			t.Errorf("%s with alt-svc=%v: flag %v, want %v", c.hop.Proto, len(c.hop.Headers) > 0, got, c.want)
		}
	}
}

// RFC 9001 Appendix A: the client Initial keys for DCID 0x8394c8f03e515708.
func TestQUICInitialKeys(t *testing.T) {
	key, iv, hp := quicClientInitialKeys([]byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08})
	if fmt.Sprintf("%x", key) != "1f369613dd76d5467730efcbe3b1a22d" ||
		fmt.Sprintf("%x", iv) != "fa044b2f42a3fd3b46fb255c" ||
		fmt.Sprintf("%x", hp) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Errorf("key %x iv %x hp %x", key, iv, hp)
	}
}
