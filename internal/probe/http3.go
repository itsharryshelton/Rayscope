package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// ErrQUICBlocked is returned when the QUIC handshake gets no reply at all.
var ErrQUICBlocked = errors.New("QUIC handshake timed out — UDP 443 blocked?")

// h3Transport sends HTTPS hops over HTTP/3 (quic-go) and plain-HTTP hops
// over the std transport. Timings: DNS is reported as usual; the QUIC
// handshake (transport and TLS 1.3 together) is reported as connect, with
// TLS 0.
type h3Transport struct {
	c  *client
	h3 *http3.Transport

	mu    sync.Mutex
	fps   map[string]*ClientFingerprint // authority -> QUIC ClientHello fingerprint
	dials map[string]*quicCapture       // authority -> socket of the latest dial
}

// h3HandshakeTimeout leaves room inside the hop timeout so a silent network
// surfaces as a handshake timeout rather than a generic deadline.
func h3HandshakeTimeout(timeoutMs int) time.Duration {
	return min(time.Duration(timeoutMs)*time.Millisecond*3/4, 8*time.Second)
}

func newH3Transport(c *client) *h3Transport {
	t := &h3Transport{c: c, fps: map[string]*ClientFingerprint{}, dials: map[string]*quicCapture{}}
	cfg := c.base.Clone()
	cfg.NextProtos = nil // http3 sets h3
	cfg.MinVersion = tls.VersionTLS13
	t.h3 = &http3.Transport{
		TLSClientConfig: cfg,
		QUICConfig: &quic.Config{
			HandshakeIdleTimeout: h3HandshakeTimeout(c.spec.TimeoutMs),
			// The connection closes itself once idle: Do only closes the
			// std transport's connections.
			MaxIdleTimeout: time.Duration(c.spec.TimeoutMs)*time.Millisecond + 5*time.Second,
		},
		DisableCompression: true,
		Dial:               t.dial,
	}
	return t
}

func (t *h3Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return t.c.tr.RoundTrip(req) // HTTP/3 is HTTPS-only; plain hops use HTTP/1.1
	}
	resp, err := t.h3.RoundTrip(req)
	t.mu.Lock()
	fp, pc := t.fps[hostPort(req)], t.dials[hostPort(req)]
	t.mu.Unlock()
	recordClient(req.Context(), fp)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && pc != nil && !pc.received() {
			return nil, ErrQUICBlocked // the hop timed out while the handshake was still unanswered
		}
		return nil, err
	}
	resp.Proto = "HTTP/3"
	return resp, nil
}

// dial resolves (honouring --resolve), opens a UDP socket and completes the
// QUIC handshake, with the SNI override applied.
func (t *h3Transport) dial(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("bad port %q", portStr)
	}
	ipStr := ""
	switch {
	case t.c.spec.ResolveIP != "" && strings.EqualFold(host, t.c.pinHost):
		ipStr = t.c.spec.ResolveIP
	case net.ParseIP(strings.Trim(host, "[]")) != nil:
		ipStr = strings.Trim(host, "[]")
	default:
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host) // fires the DNS trace hooks
		if err != nil {
			return nil, err
		}
		ipStr = pickIPAddr(ips)
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("no address for %s", host)
	}
	if t.c.spec.SNI != "" && strings.EqualFold(host, t.c.pinHost) {
		tlsCfg.ServerName = t.c.spec.SNI
	}
	network := "udp6"
	if ip.To4() != nil {
		network = "udp4"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	pc := newQUICCapture(udp)
	key := canonAddr(addr)
	t.mu.Lock()
	t.dials[key] = pc
	t.mu.Unlock()
	raddr := &net.UDPAddr{IP: ip, Port: port}
	trace := httptrace.ContextClientTrace(ctx)
	if trace != nil && trace.ConnectStart != nil {
		trace.ConnectStart("udp", raddr.String())
	}
	conn, err := quic.Dial(ctx, pc, raddr, tlsCfg, cfg)
	if trace != nil && trace.ConnectDone != nil {
		trace.ConnectDone("udp", raddr.String(), err)
	}
	fp := fingerprintHello(pc.hello(), 'q', "go", "quic-go (Go crypto/tls)")
	recordClient(ctx, fp)
	t.mu.Lock()
	t.fps[key] = fp
	t.mu.Unlock()
	if err != nil {
		udp.Close()
		return nil, quicDialErr(err, pc.received())
	}
	go func() {
		<-conn.Context().Done()
		udp.Close()
	}()
	return conn, nil
}

func pickIPAddr(ips []net.IPAddr) string {
	for _, a := range ips {
		if a.IP.To4() != nil {
			return a.IP.String()
		}
	}
	if len(ips) > 0 {
		return ips[0].IP.String()
	}
	return ""
}

// quicDialErr turns a handshake that never got a reply into ErrQUICBlocked.
func quicDialErr(err error, gotReply bool) error {
	var idle *quic.IdleTimeoutError
	var hs *quic.HandshakeTimeoutError
	if !gotReply && (errors.As(err, &idle) || errors.As(err, &hs) || errors.Is(err, context.DeadlineExceeded)) {
		return ErrQUICBlocked
	}
	if errors.As(err, &hs) {
		return fmt.Errorf("QUIC handshake timed out (the server replied but didn't finish): %w", err)
	}
	return err
}

// http3Flags adds observations about HTTP/3: alt-svc advertises h3 but the
// hop used HTTP/1.1 or HTTP/2.
func http3Flags(hop *Hop) []Flag {
	if hop.Status == 0 || hop.Proto == "HTTP/3" {
		return nil
	}
	for _, h := range hop.Headers {
		if h.Name == "alt-svc" && strings.Contains(h.Value, "h3") {
			return []Flag{{Level: "info", Text: "HTTP/3 available — try --http 3"}}
		}
	}
	return nil
}
