package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultUserAgent mimics curl so results line up with curl-based runbooks.
const DefaultUserAgent = "curl/8.18.0"

const (
	defaultTimeoutMs    = 20000
	defaultMaxRedirects = 10
	defaultMaxBody      = 1 << 20
	maxBodyKept         = 64 << 10
)

// Normalize fills defaults and tidies a spec. It is idempotent.
func Normalize(s RequestSpec) RequestSpec {
	s.Method = strings.ToUpper(strings.TrimSpace(s.Method))
	if s.Method == "" {
		s.Method = http.MethodGet
	}
	s.URL = strings.TrimSpace(s.URL)
	if s.URL != "" && !strings.Contains(s.URL, "://") {
		s.URL = "https://" + s.URL
	}
	switch s.HTTPVersion {
	case "1.1", "2", "3":
	case "1", "http1.1", "HTTP/1.1":
		s.HTTPVersion = "1.1"
	case "h2", "http2", "HTTP/2":
		s.HTTPVersion = "2"
	case "h3", "http3", "HTTP/3":
		s.HTTPVersion = "3"
	default:
		s.HTTPVersion = "auto"
	}
	s.TLSProfile = NormalizeTLSProfile(s.TLSProfile)
	if s.TimeoutMs <= 0 {
		s.TimeoutMs = defaultTimeoutMs
	}
	if s.MaxRedirects <= 0 {
		s.MaxRedirects = defaultMaxRedirects
	}
	if s.MaxBodyBytes <= 0 {
		s.MaxBodyBytes = defaultMaxBody
	}
	s.ResolveIP = strings.Trim(strings.TrimSpace(s.ResolveIP), "[]")
	s.SNI = strings.TrimSpace(s.SNI)
	var hs []Header
	hasUA, hasAccept := false, false
	for _, h := range s.Headers {
		h.Name = strings.TrimSpace(h.Name)
		if h.Name == "" {
			continue
		}
		if strings.EqualFold(h.Name, "user-agent") {
			hasUA = true
		}
		if strings.EqualFold(h.Name, "accept") {
			hasAccept = true
		}
		hs = append(hs, h)
	}
	if !hasUA {
		hs = append(hs, Header{Name: "User-Agent", Value: DefaultUserAgent})
	}
	if !hasAccept {
		hs = append(hs, Header{Name: "Accept", Value: "*/*"})
	}
	s.Headers = hs
	return s
}

type hopTrace struct {
	start, dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone time.Time
	wrote, firstByte, end                                            time.Time
	dnsAddrs                                                         []string
	remote, connAddr                                                 string
	reused                                                           bool
	tlsState                                                         *tls.ConnectionState
	tlsErr                                                           error
	conn                                                             net.Conn           // from GotConn
	client                                                           *ClientFingerprint // ClientHello sent on a connection dialled for this hop
}

func ms(a, b time.Time) float64 {
	if a.IsZero() || b.IsZero() || b.Before(a) {
		return 0
	}
	return float64(b.Sub(a).Microseconds()) / 1000
}

func (t *hopTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { t.dnsStart = time.Now() },
		DNSDone: func(i httptrace.DNSDoneInfo) {
			t.dnsDone = time.Now()
			for _, a := range i.Addrs {
				t.dnsAddrs = append(t.dnsAddrs, a.IP.String())
			}
		},
		ConnectStart: func(_, _ string) {
			if t.connStart.IsZero() {
				t.connStart = time.Now()
			}
		},
		ConnectDone: func(_, addr string, err error) {
			if err == nil {
				t.connDone = time.Now()
				if t.connAddr == "" {
					t.connAddr = addr
				}
			}
		},
		// The transport re-fires these after our DialTLSContext has already
		// handshaken, so only the first start/done pair is real.
		TLSHandshakeStart: func() {
			if t.tlsStart.IsZero() {
				t.tlsStart = time.Now()
			}
		},
		TLSHandshakeDone: func(st tls.ConnectionState, err error) {
			if t.tlsDone.IsZero() {
				t.tlsDone = time.Now()
				t.tlsState = &st
				t.tlsErr = err
			}
		},
		GotConn: func(i httptrace.GotConnInfo) {
			t.reused = i.Reused
			t.conn = i.Conn
			if i.Conn != nil {
				t.remote = i.Conn.RemoteAddr().String()
			}
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { t.wrote = time.Now() },
		GotFirstResponseByte: func() { t.firstByte = time.Now() },
	}
}

func (t *hopTrace) timing() Timing {
	tm := Timing{
		DNSMs:       ms(t.dnsStart, t.dnsDone),
		ConnectMs:   ms(t.connStart, t.connDone),
		TLSMs:       ms(t.tlsStart, t.tlsDone),
		WaitMs:      ms(t.wrote, t.firstByte),
		TransferMs:  ms(t.firstByte, t.end),
		FirstByteMs: ms(t.start, t.firstByte),
		TotalMs:     ms(t.start, t.end),
	}
	return tm
}

type client struct {
	spec    RequestSpec
	pinHost string
	tr      *http.Transport
	hc      *http.Client
	base    *tls.Config
	dial    func(ctx context.Context, network, addr string) (net.Conn, error) // TCP, honouring --resolve
	conns   sync.Map                                                          // net.Conn -> connInfo
}

func newClient(spec RequestSpec, pinHost string) (*client, error) {
	c := &client{spec: spec, pinHost: strings.ToLower(pinHost)}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}

	base := &tls.Config{InsecureSkipVerify: spec.Insecure, MinVersion: tls.VersionTLS10}
	if spec.ClientCert != "" {
		pair, err := tls.LoadX509KeyPair(spec.ClientCert, firstNonEmpty(spec.ClientKey, spec.ClientCert))
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		base.Certificates = []tls.Certificate{pair}
	}
	switch spec.HTTPVersion {
	case "1.1":
		base.NextProtos = []string{"http/1.1"}
	case "2":
		base.NextProtos = []string{"h2"}
	default:
		base.NextProtos = []string{"h2", "http/1.1"}
	}

	pinned := func(host string) bool { return spec.ResolveIP != "" && strings.EqualFold(host, c.pinHost) }
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err == nil && pinned(host) {
			addr = net.JoinHostPort(spec.ResolveIP, port)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := base.Clone()
		cfg.ServerName = host
		if spec.SNI != "" && (strings.EqualFold(host, c.pinHost)) {
			cfg.ServerName = spec.SNI
		}
		trace := httptrace.ContextClientTrace(ctx)
		if trace != nil && trace.TLSHandshakeStart != nil {
			trace.TLSHandshakeStart()
		}
		capture := newHelloCapture(raw)
		tc := tls.Client(capture, cfg)
		err = tc.HandshakeContext(ctx)
		if trace != nil && trace.TLSHandshakeDone != nil {
			trace.TLSHandshakeDone(tc.ConnectionState(), err)
		}
		c.noteGoHello(ctx, tc, capture, err)
		if err != nil {
			raw.Close()
			return nil, err
		}
		return tc, nil
	}

	tr := &http.Transport{
		DialContext:           dial,
		DialTLSContext:        dialTLS,
		TLSClientConfig:       base,
		ForceAttemptHTTP2:     spec.HTTPVersion != "1.1",
		DisableCompression:    true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: time.Duration(spec.TimeoutMs) * time.Millisecond,
		ExpectContinueTimeout: time.Second,
	}
	if spec.SNI != "" {
		tr.TLSClientConfig = base.Clone()
		tr.TLSClientConfig.ServerName = spec.SNI
	}
	p := new(http.Protocols)
	switch spec.HTTPVersion {
	case "1.1":
		p.SetHTTP1(true)
	case "2":
		p.SetHTTP2(true)
		p.SetUnencryptedHTTP2(true)
	default:
		p.SetHTTP1(true)
		p.SetHTTP2(true)
	}
	tr.Protocols = p
	if spec.Proxy != "" {
		pu, err := url.Parse(spec.Proxy)
		if err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	c.tr, c.base, c.dial = tr, base, dial
	rt, err := c.roundTripper()
	if err != nil {
		return nil, err
	}
	c.hc = &http.Client{
		Transport:     rt,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// Do executes the spec, following redirects if asked, recording every hop.
func Do(ctx context.Context, spec RequestSpec) *RequestResult {
	spec = Normalize(spec)
	res := &RequestResult{Spec: spec, StartedAt: time.Now()}
	u, err := url.Parse(spec.URL)
	if err != nil || u.Host == "" {
		res.Error = "invalid URL: " + spec.URL
		return res
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		res.Error = "unsupported scheme: " + u.Scheme
		return res
	}
	c, err := newClient(spec, u.Hostname())
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer c.tr.CloseIdleConnections()

	method, body, cur := spec.Method, spec.Body, u
	visited := map[string]int{loopKey(method, cur): 0} // request -> hop index, for loop detection
	for i := 0; ; i++ {
		hop := c.hop(ctx, method, cur, body, strings.EqualFold(cur.Hostname(), u.Hostname()))
		res.Hops = append(res.Hops, hop)
		if hop.Error != "" {
			res.Error = hop.Error
			break
		}
		if !spec.FollowRedirects {
			noteSelfRedirect(res, cur)
		}
		if !spec.FollowRedirects || hop.Location == "" || hop.Status < 300 || hop.Status > 399 || hop.Status == 304 {
			break
		}
		next, err := cur.Parse(hop.Location)
		if err != nil {
			res.Error = "bad Location header: " + hop.Location
			break
		}
		if hop.Status == 303 || (hop.Status == 301 || hop.Status == 302) && method == http.MethodPost {
			if method != http.MethodHead {
				method = http.MethodGet
			}
			body = ""
		}
		if j, seen := visited[loopKey(method, next)]; seen {
			markRedirectLoop(res, j) // stop early: following again would only repeat
			break
		}
		if i+1 > spec.MaxRedirects {
			res.Error = fmt.Sprintf("stopped after %d redirects", spec.MaxRedirects)
			break
		}
		visited[loopKey(method, next)] = i + 1
		cur = next
	}
	return res
}

func (c *client) hop(ctx context.Context, method string, u *url.URL, body string, sameHost bool) Hop {
	hop := Hop{URL: u.String(), Method: method}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.spec.TimeoutMs)*time.Millisecond)
	defer cancel()

	t := &hopTrace{}
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(withHopRecorder(httptrace.WithClientTrace(ctx, t.clientTrace()), t), method, u.String(), rdr)
	if err != nil {
		hop.Error = err.Error()
		return hop
	}
	host := u.Host
	for _, h := range c.spec.Headers {
		if strings.EqualFold(h.Name, "host") {
			if sameHost {
				req.Host = h.Value
				host = h.Value
			}
			continue
		}
		if !sameHost && (strings.EqualFold(h.Name, "authorization") || strings.EqualFold(h.Name, "cookie")) {
			continue
		}
		req.Header.Add(h.Name, h.Value)
	}
	hop.RequestHeaders = append(hop.RequestHeaders, Header{Name: "Host", Value: host})
	for _, k := range sortedKeys(req.Header) {
		for _, v := range req.Header[k] {
			if v == "" && strings.EqualFold(k, "user-agent") {
				continue // empty UA => header omitted
			}
			hop.RequestHeaders = append(hop.RequestHeaders, Header{Name: k, Value: v})
		}
	}
	if body != "" {
		hop.RequestHeaders = append(hop.RequestHeaders, Header{Name: "Content-Length", Value: fmt.Sprint(len(body))})
	}

	t.start = time.Now()
	resp, err := c.hc.Do(req)
	if err != nil {
		t.end = time.Now()
		hop.Error = cleanErr(err)
		c.fillConn(&hop, t, u)
		c.finishTLS(&hop, t, tlsHost(c, u), nil)
		hop.Timing = t.timing()
		return hop
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(c.spec.MaxBodyBytes)+1))
	t.end = time.Now()
	if len(raw) > c.spec.MaxBodyBytes {
		raw = raw[:c.spec.MaxBodyBytes]
		hop.BodyTruncated = true
	}

	hop.Status = resp.StatusCode
	hop.StatusText = http.StatusText(resp.StatusCode)
	hop.Proto = resp.Proto
	for _, k := range sortedKeys(resp.Header) {
		for _, v := range resp.Header[k] {
			hop.Headers = append(hop.Headers, Header{Name: strings.ToLower(k), Value: v})
		}
	}
	if len(resp.TransferEncoding) > 0 {
		hop.Headers = append(hop.Headers, Header{Name: "transfer-encoding", Value: strings.Join(resp.TransferEncoding, ", ")})
	}
	hop.Location = resp.Header.Get("Location")
	hop.ContentType = resp.Header.Get("Content-Type")
	hop.Encoding = resp.Header.Get("Content-Encoding")
	hop.WireBytes = int64(len(raw))
	c.fillConn(&hop, t, u)
	if resp.TLS != nil {
		hop.TLS = summariseTLS(resp.TLS, tlsHost(c, u), c.spec.Insecure, false)
	}
	c.finishTLS(&hop, t, tlsHost(c, u), resp.TLS)
	hop.Timing = t.timing()

	decoded, decErr := decodeBody(raw, hop.Encoding)
	if decErr != nil {
		hop.BodyNote = "could not decode " + hop.Encoding + ": " + decErr.Error()
		decoded = raw
	}
	hop.BodyBytes = int64(len(decoded))
	hop.BodyIsText = isText(hop.ContentType, decoded)
	if hop.BodyIsText {
		hop.Body = clipUTF8(decoded, maxBodyKept)
		if len(decoded) > maxBodyKept {
			hop.BodyTruncated = true
		}
	} else if len(decoded) > 0 {
		hop.BodyNote = strings.TrimSpace(hop.BodyNote + fmt.Sprintf(" binary body, %d bytes; first bytes: % x", len(decoded), decoded[:min(32, len(decoded))]))
	}
	if readErr != nil {
		hop.BodyNote = strings.TrimSpace(hop.BodyNote + " body read error: " + cleanErr(readErr))
	}
	if method == http.MethodHead {
		hop.BodyNote = "HEAD request: no body"
	}
	hop.Detect = Detect(hop.Status, hop.Headers, hop.Body, hop.RemoteIP)
	hop.Detect.Flags = append(hop.Detect.Flags, http3Flags(&hop)...)
	return hop
}

func tlsHost(c *client, u *url.URL) string {
	if c.spec.SNI != "" && strings.EqualFold(u.Hostname(), c.pinHost) {
		return c.spec.SNI
	}
	return u.Hostname()
}

func (c *client) fillConn(hop *Hop, t *hopTrace, u *url.URL) {
	hop.RemoteAddr = firstNonEmpty(t.remote, t.connAddr)
	if hop.RemoteAddr != "" {
		if h, _, err := net.SplitHostPort(hop.RemoteAddr); err == nil {
			hop.RemoteIP = h
		}
	}
	hop.RemoteIsCF = IsCloudflareIP(hop.RemoteIP)
	hop.ConnReused = t.reused
	hop.ResolvedIPs = t.dnsAddrs
	switch {
	case c.spec.Proxy != "":
		hop.ResolvedBy = "proxy"
	case t.reused:
		hop.ResolvedBy = "reused connection"
	case c.spec.ResolveIP != "" && strings.EqualFold(u.Hostname(), c.pinHost):
		hop.ResolvedBy = "override (--resolve)"
	case net.ParseIP(u.Hostname()) != nil:
		hop.ResolvedBy = "IP literal"
	default:
		hop.ResolvedBy = "dns"
	}
	if hop.TLS == nil && t.tlsState != nil {
		// Handshake failed (e.g. bad cert) — still show what the server sent.
		st := *t.tlsState
		var cve *tls.CertificateVerificationError
		if len(st.PeerCertificates) == 0 && errors.As(t.tlsErr, &cve) {
			st.PeerCertificates = cve.UnverifiedCertificates
		}
		if len(st.PeerCertificates) > 0 {
			s := summariseTLS(&st, tlsHost(c, u), true, false)
			if t.tlsErr != nil {
				s.Verified = false
				s.VerifyError = cleanErr(t.tlsErr)
			}
			hop.TLS = s
		}
	}
}

func cleanErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout: " + err.Error()
	}
	return strings.TrimSuffix(strings.TrimSpace(err.Error()), ":")
}

func sortedKeys(h http.Header) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
