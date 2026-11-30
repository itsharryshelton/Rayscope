package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/idna"
)

// TLSProfileInfo describes a client TLS profile for pickers and help text.
type TLSProfileInfo struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Hello string `json:"hello"` // what builds the ClientHello
}

// h2Profile is the HTTP/2 connection preface a browser sends, as far as
// golang.org/x/net/http2 can reproduce it (values, not order).
type h2Profile struct {
	headerTable   int    // SETTINGS_HEADER_TABLE_SIZE (0: default, not sent)
	streamWindow  int    // SETTINGS_INITIAL_WINDOW_SIZE
	connWindow    int    // connection-level WINDOW_UPDATE increment
	maxHeaderList uint32 // SETTINGS_MAX_HEADER_LIST_SIZE (0: not sent)
}

type tlsProfileDef struct {
	key, label string
	id         utls.ClientHelloID
	h2         h2Profile
}

// Published Akamai HTTP/2 fingerprints of the browsers (settings values and
// the connection WINDOW_UPDATE): Chrome/Edge 1:65536;2:0;4:6291456;6:262144|15663105,
// Firefox 1:65536;2:0;4:131072;5:16384|12517377, Safari 4:4194304;3:100|10485760.
var (
	h2Chrome  = h2Profile{headerTable: 65536, streamWindow: 6291456, connWindow: 15663105, maxHeaderList: 262144}
	h2Firefox = h2Profile{headerTable: 65536, streamWindow: 131072, connWindow: 12517377}
	h2Safari  = h2Profile{streamWindow: 4194304, connWindow: 10485760}
)

// Edge is Chromium and sends Chrome's ClientHello; utls's own HelloEdge_Auto
// is Edge 85 (2020), so the edge profile uses HelloChrome_Auto.
var browserProfiles = []tlsProfileDef{
	{"chrome", "Chrome", utls.HelloChrome_Auto, h2Chrome},
	{"firefox", "Firefox", utls.HelloFirefox_Auto, h2Firefox},
	{"safari", "Safari (macOS)", utls.HelloSafari_Auto, h2Safari},
	{"ios", "iOS Safari", utls.HelloIOS_Auto, h2Safari},
	{"edge", "Edge", utls.HelloChrome_Auto, h2Chrome},
}

// TLSProfiles lists the client TLS profiles. "go" is Go's own crypto/tls;
// the others impersonate a browser ClientHello with uTLS.
var TLSProfiles = func() []TLSProfileInfo {
	out := []TLSProfileInfo{{Key: "go", Label: "Go (crypto/tls)", Hello: "Go crypto/tls"}}
	for _, p := range browserProfiles {
		out = append(out, TLSProfileInfo{Key: p.key, Label: p.label, Hello: "uTLS " + p.id.Str()})
	}
	return out
}()

// NormalizeTLSProfile lower-cases a profile key; "" and Go aliases become "".
func NormalizeTLSProfile(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "go", "golang", "default", "none", "crypto/tls":
		return ""
	}
	return s
}

// IsBrowserTLSProfile reports whether s selects browser ClientHello
// impersonation (anything but Go's own TLS).
func IsBrowserTLSProfile(s string) bool { return NormalizeTLSProfile(s) != "" }

// TLSProfileKey is the display key: "go" for the default.
func TLSProfileKey(s string) string {
	if s = NormalizeTLSProfile(s); s == "" {
		return "go"
	}
	return s
}

func findTLSProfile(key string) (tlsProfileDef, error) {
	for _, p := range browserProfiles {
		if p.key == key {
			return p, nil
		}
	}
	var keys []string
	for _, p := range TLSProfiles {
		keys = append(keys, p.Key)
	}
	return tlsProfileDef{}, fmt.Errorf("unknown TLS profile %q (use %s)", key, strings.Join(keys, ", "))
}

// roundTripper picks the transport for the spec: Go's std transport, uTLS
// browser impersonation, or HTTP/3.
func (c *client) roundTripper() (http.RoundTripper, error) {
	browser := c.spec.TLSProfile != ""
	var prof tlsProfileDef
	if browser {
		var err error
		if prof, err = findTLSProfile(c.spec.TLSProfile); err != nil {
			return nil, err
		}
	}
	if c.spec.HTTPVersion == "3" {
		if browser {
			return nil, errors.New("browser TLS profiles don't apply to HTTP/3 (quic-go uses Go's own TLS stack): use the go profile for HTTP/3, or HTTP auto/1.1/2 with a browser profile")
		}
		if c.spec.Proxy != "" {
			return nil, errors.New("HTTP/3 can't be sent through a proxy")
		}
		return newH3Transport(c), nil
	}
	if !browser {
		return c.tr, nil
	}
	if c.spec.Proxy != "" {
		return nil, errors.New("browser TLS profiles can't be used through a proxy")
	}
	return newBrowserTransport(c, prof), nil
}

// ---- authorisation ----

// ErrBrowserTLSScope is returned when a browser TLS profile is used without
// an authoriser that allows the host.
var ErrBrowserTLSScope = errors.New("browser TLS profiles are limited to the active customer's zones — set an active customer that owns this host")

// TLSProfileAuthoriser decides whether a browser TLS profile may be used
// against host (lower-case, no port). It returns nil to allow.
type TLSProfileAuthoriser func(host string) error

type tlsAuthKey struct{}

// WithTLSProfileAuthoriser installs the policy that browser TLS profiles are
// checked against. Without one, every browser profile is refused, so a front
// end that bypasses the service layer fails closed.
func WithTLSProfileAuthoriser(ctx context.Context, f TLSProfileAuthoriser) context.Context {
	return context.WithValue(ctx, tlsAuthKey{}, f)
}

// AuthoriseTLSProfile checks every host a browser-profile connection names
// (URL host, SNI, Host header).
func AuthoriseTLSProfile(ctx context.Context, hosts ...string) error {
	f, _ := ctx.Value(tlsAuthKey{}).(TLSProfileAuthoriser)
	if f == nil {
		return ErrBrowserTLSScope
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		h = CanonicalHost(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if err := f(h); err != nil {
			return err
		}
	}
	return nil
}

// CanonicalHost lower-cases a host, dropping any port, brackets and trailing dot.
func CanonicalHost(h string) string {
	h = strings.TrimSpace(h)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// ---- per-hop recording ----

type hopRecKey struct{}

func withHopRecorder(ctx context.Context, t *hopTrace) context.Context {
	return context.WithValue(ctx, hopRecKey{}, t)
}

// recordClient notes the fingerprint of a connection dialled for this hop.
func recordClient(ctx context.Context, fp *ClientFingerprint) {
	if t, ok := ctx.Value(hopRecKey{}).(*hopTrace); ok && t != nil && fp != nil {
		t.client = fp
	}
}

type connInfo struct {
	state *tls.ConnectionState
	fp    *ClientFingerprint
}

func (c *client) remember(conn net.Conn, info connInfo) { c.conns.Store(conn, info) }

func (c *client) lookup(conn net.Conn) (connInfo, bool) {
	if conn == nil {
		return connInfo{}, false
	}
	v, ok := c.conns.Load(conn)
	if !ok {
		return connInfo{}, false
	}
	return v.(connInfo), true
}

// noteGoHello fingerprints the ClientHello Go's crypto/tls sent.
func (c *client) noteGoHello(ctx context.Context, tc *tls.Conn, cap *helloCapture, hsErr error) {
	fp := fingerprintHello(cap.hello(), 't', "go", "Go crypto/tls")
	recordClient(ctx, fp)
	if hsErr == nil {
		st := tc.ConnectionState()
		c.remember(tc, connInfo{state: &st, fp: fp})
	}
}

// finishTLS completes the hop's TLS summary: the connection state when the
// transport didn't report it (uTLS over HTTP/1.1) and the client fingerprint.
func (c *client) finishTLS(hop *Hop, t *hopTrace, host string, respTLS *tls.ConnectionState) {
	info, ok := c.lookup(t.conn)
	if respTLS == nil && ok && info.state != nil {
		hop.TLS = summariseTLS(info.state, host, c.spec.Insecure, false)
	}
	fp := t.client
	if fp == nil && ok {
		fp = info.fp
	}
	if fp == nil {
		return
	}
	if hop.TLS == nil {
		hop.TLS = &TLSSummary{ServerName: host} // handshake failed before any certificate
	}
	cp := *fp
	hop.TLS.Client = &cp
}

// ---- uTLS transport ----

// browserConn is a uTLS connection that reports a crypto/tls
// ConnectionState (so x/net/http2 fills resp.TLS) and can capture the
// HTTP/2 preface it writes.
type browserConn struct {
	*utls.UConn
	state tls.ConnectionState
	fp    *ClientFingerprint
	h2cap *h2Capture
}

func (b *browserConn) ConnectionState() tls.ConnectionState { return b.state }

func (b *browserConn) Write(p []byte) (int, error) {
	if b.h2cap != nil {
		b.h2cap.add(p)
	}
	return b.UConn.Write(p)
}

// browserTransport sends HTTPS through a uTLS ClientHello and picks HTTP/2
// (x/net/http2) or HTTP/1.1 (the client's std transport) from the ALPN the
// server negotiated. Plain-HTTP hops use the std transport unchanged.
type browserTransport struct {
	c    *client
	prof tlsProfileDef
	h1   *http.Transport
	h2   *http2.Transport

	mu      sync.Mutex
	h2conns map[string]*http2.ClientConn
	h2raw   map[*http2.ClientConn]*browserConn
	proto   map[string]string // addr -> negotiated ALPN
	pending map[string]*browserConn
}

func newBrowserTransport(c *client, prof tlsProfileDef) *browserTransport {
	bt := &browserTransport{c: c, prof: prof, h1: c.tr,
		h2conns: map[string]*http2.ClientConn{}, h2raw: map[*http2.ClientConn]*browserConn{},
		proto: map[string]string{}, pending: map[string]*browserConn{}}
	// The std transport can't speak h2 over a non-crypto/tls conn: it carries
	// HTTP/1.1 (and plain HTTP), dialling TLS through uTLS.
	p := new(http.Protocols)
	p.SetHTTP1(true)
	c.tr.Protocols = p
	c.tr.DialTLSContext = bt.dialH1

	t1 := &http.Transport{HTTP2: &http.HTTP2Config{
		MaxReceiveBufferPerConnection: prof.h2.connWindow,
		MaxReceiveBufferPerStream:     prof.h2.streamWindow,
		MaxDecoderHeaderTableSize:     prof.h2.headerTable,
		MaxReadFrameSize:              16384,
	}}
	h2t, err := http2.ConfigureTransports(t1)
	if err != nil {
		h2t = &http2.Transport{}
	}
	h2t.MaxHeaderListSize = 0xffffffff // not sent
	if prof.h2.maxHeaderList != 0 {
		h2t.MaxHeaderListSize = prof.h2.maxHeaderList
	}
	h2t.DisableCompression = true
	h2t.IdleConnTimeout = 15 * time.Second // Do only closes the std transport's idle conns
	bt.h2 = h2t
	return bt
}

func (bt *browserTransport) alpn() []string {
	switch bt.c.spec.HTTPVersion {
	case "1.1":
		return []string{"http/1.1"}
	case "2":
		return []string{"h2"}
	}
	return []string{"h2", "http/1.1"}
}

// hostPort is the request's TLS dial address, normalised like canonAddr.
func hostPort(u *http.Request) string {
	port := u.URL.Port()
	if port == "" {
		port = "443"
	}
	return canonAddr(net.JoinHostPort(u.URL.Hostname(), port))
}

// canonAddr normalises host:port (IDNA, lower case) so the addresses this
// transport keys connections by match the ones net/http dials.
func canonAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.ToLower(addr)
	}
	if a, err := idna.Lookup.ToASCII(host); err == nil {
		host = a
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func (bt *browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return bt.h1.RoundTrip(req)
	}
	if err := AuthoriseTLSProfile(req.Context(), req.URL.Hostname(), req.Host, bt.sni(req.URL.Hostname())); err != nil {
		return nil, err
	}
	addr := hostPort(req)
	bt.mu.Lock()
	cc, proto := bt.h2conns[addr], bt.proto[addr]
	raw := bt.h2raw[cc]
	bt.mu.Unlock()
	if cc != nil && cc.CanTakeNewRequest() {
		gotConn(req, raw, true)
		return bt.h2RoundTrip(cc, raw, req)
	}
	if bt.c.spec.HTTPVersion == "1.1" || proto == "http/1.1" {
		return bt.h1.RoundTrip(req)
	}
	conn, err := bt.dial(req.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	if conn.state.NegotiatedProtocol != "h2" {
		if bt.c.spec.HTTPVersion == "2" {
			conn.Close()
			return nil, fmt.Errorf("server did not negotiate HTTP/2 (ALPN %q)", conn.state.NegotiatedProtocol)
		}
		bt.mu.Lock()
		bt.proto[addr] = "http/1.1"
		bt.pending[addr] = conn
		bt.mu.Unlock()
		resp, err := bt.h1.RoundTrip(req)
		bt.mu.Lock()
		if bt.pending[addr] == conn { // never handed over: don't leak it
			delete(bt.pending, addr)
			conn.Close()
		}
		bt.mu.Unlock()
		return resp, err
	}
	conn.h2cap = &h2Capture{}
	cc, err = bt.h2.NewClientConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	bt.mu.Lock()
	bt.h2conns[addr], bt.h2raw[cc], bt.proto[addr] = cc, conn, "h2"
	bt.mu.Unlock()
	gotConn(req, conn, false)
	return bt.h2RoundTrip(cc, conn, req)
}

func (bt *browserTransport) h2RoundTrip(cc *http2.ClientConn, conn *browserConn, req *http.Request) (*http.Response, error) {
	resp, err := cc.RoundTrip(req)
	if conn != nil && conn.h2cap != nil && conn.fp != nil && conn.fp.HTTP2 == "" {
		if fp := conn.h2cap.fingerprint(); fp != "" {
			conn.fp.HTTP2 = fp
			conn.h2cap.stop()
		}
	}
	return resp, err
}

func gotConn(req *http.Request, conn net.Conn, reused bool) {
	if tr := httptrace.ContextClientTrace(req.Context()); tr != nil && tr.GotConn != nil && conn != nil {
		tr.GotConn(httptrace.GotConnInfo{Conn: conn, Reused: reused})
	}
}

// dialH1 is the std transport's DialTLSContext: it hands over a connection
// RoundTrip already opened (whose ALPN came back http/1.1), or dials anew.
func (bt *browserTransport) dialH1(ctx context.Context, network, addr string) (net.Conn, error) {
	bt.mu.Lock()
	conn := bt.pending[canonAddr(addr)]
	delete(bt.pending, canonAddr(addr))
	bt.mu.Unlock()
	if conn != nil {
		return conn, nil
	}
	host, _, _ := net.SplitHostPort(addr)
	if err := AuthoriseTLSProfile(ctx, host, bt.sni(host)); err != nil {
		return nil, err
	}
	conn, err := bt.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if p := conn.state.NegotiatedProtocol; p == "h2" {
		conn.Close()
		return nil, errors.New("server switched to HTTP/2 on a new connection; retry with --http 2")
	}
	return conn, nil
}

func (bt *browserTransport) sni(host string) string {
	if bt.c.spec.SNI != "" && strings.EqualFold(host, bt.c.pinHost) {
		return bt.c.spec.SNI
	}
	return host
}

// dial opens a TCP connection (honouring --resolve) and runs a uTLS
// handshake with the profile's ClientHello.
func (bt *browserTransport) dial(ctx context.Context, network, addr string) (*browserConn, error) {
	host, _, _ := net.SplitHostPort(addr)
	sni := bt.sni(host)
	if err := AuthoriseTLSProfile(ctx, host, sni); err != nil {
		return nil, err
	}
	raw, err := bt.c.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	capture := newHelloCapture(raw)
	cfg := &utls.Config{ServerName: sni, InsecureSkipVerify: bt.c.spec.Insecure}
	for _, cert := range bt.c.base.Certificates {
		cfg.Certificates = append(cfg.Certificates, utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf})
	}
	uc := utls.UClient(capture, cfg, utls.HelloCustom)
	spec, err := utls.UTLSIdToSpec(bt.prof.id)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS profile %s: %w", bt.prof.key, err)
	}
	for _, e := range spec.Extensions {
		if a, ok := e.(*utls.ALPNExtension); ok {
			a.AlpnProtocols = bt.alpn()
		}
	}
	if err := uc.ApplyPreset(&spec); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS profile %s: %w", bt.prof.key, err)
	}
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	err = uc.HandshakeContext(ctx)
	st := stdState(uc)
	err = stdTLSErr(err)
	if trace != nil && trace.TLSHandshakeDone != nil {
		trace.TLSHandshakeDone(st, err)
	}
	fp := fingerprintHello(capture.hello(), 't', bt.prof.key, "uTLS "+bt.prof.id.Str())
	recordClient(ctx, fp)
	if err != nil {
		raw.Close()
		return nil, err
	}
	bc := &browserConn{UConn: uc, state: st, fp: fp}
	bt.c.remember(bc, connInfo{state: &st, fp: fp})
	return bc, nil
}

// stdState converts uTLS's connection state to crypto/tls's.
func stdState(uc *utls.UConn) tls.ConnectionState {
	u := uc.ConnectionState()
	st := tls.ConnectionState{
		Version: u.Version, HandshakeComplete: u.HandshakeComplete, DidResume: u.DidResume,
		CipherSuite: u.CipherSuite, NegotiatedProtocol: u.NegotiatedProtocol, ServerName: u.ServerName,
		PeerCertificates: u.PeerCertificates, VerifiedChains: u.VerifiedChains,
		SignedCertificateTimestamps: u.SignedCertificateTimestamps, OCSPResponse: u.OCSPResponse,
		TLSUnique: u.TLSUnique, ECHAccepted: u.ECHAccepted,
	}
	if sh := uc.HandshakeState.ServerHello; sh != nil && u.Version == tls.VersionTLS13 {
		st.CurveID = tls.CurveID(sh.ServerShare.Group)
	}
	return st
}

// stdTLSErr maps uTLS's certificate error onto crypto/tls's, so the hop can
// still show the chain the server sent.
func stdTLSErr(err error) error {
	var ue *utls.CertificateVerificationError
	if errors.As(err, &ue) {
		return &tls.CertificateVerificationError{UnverifiedCertificates: ue.UnverifiedCertificates, Err: ue.Err}
	}
	return err
}
