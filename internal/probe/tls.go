package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TLSSpec describes a TLS inspection.
type TLSSpec struct {
	Host         string   `json:"host" jsonschema:"hostname, host:port or URL"`
	Port         int      `json:"port,omitempty" jsonschema:"port, default 443"`
	SNI          string   `json:"sni,omitempty" jsonschema:"SNI to send, default the host"`
	ResolveIP    string   `json:"resolveIp,omitempty" jsonschema:"connect to this IP instead of resolving host"`
	ALPN         []string `json:"alpn,omitempty" jsonschema:"ALPN protocols to offer, default h2,http/1.1"`
	ScanVersions bool     `json:"scanVersions,omitempty" jsonschema:"probe TLS 1.0-1.3 support and key exchange groups (incl. post-quantum)"`
	ScanCiphers  bool     `json:"scanCiphers,omitempty" jsonschema:"enumerate accepted TLS 1.2 cipher suites"`
	ClientCert   string   `json:"clientCert,omitempty"`
	ClientKey    string   `json:"clientKey,omitempty"`
	TimeoutMs    int      `json:"timeoutMs,omitempty"`
}

// VersionSupport is the result of probing one protocol version.
type VersionSupport struct {
	Version     string `json:"version"`
	Supported   bool   `json:"supported"`
	Cipher      string `json:"cipher,omitempty"`
	KeyExchange string `json:"keyExchange,omitempty"`
	Error       string `json:"error,omitempty"`
}

// GroupSupport is the result of probing one key exchange group (TLS 1.3).
type GroupSupport struct {
	Group       string `json:"group"`
	Supported   bool   `json:"supported"`
	PostQuantum bool   `json:"postQuantum"`
}

// CipherSupport is the result of probing one TLS 1.2 cipher suite.
type CipherSupport struct {
	Name      string `json:"name"`
	Supported bool   `json:"supported"`
	Insecure  bool   `json:"insecure"`
}

// TLSResult is a full TLS inspection outcome.
type TLSResult struct {
	Spec           TLSSpec          `json:"spec"`
	StartedAt      time.Time        `json:"startedAt"`
	Host           string           `json:"host"`
	Port           int              `json:"port"`
	SNI            string           `json:"sni"`
	IP             string           `json:"ip,omitempty"`
	ResolvedIPs    []string         `json:"resolvedIps,omitempty"`
	IsCloudflareIP bool             `json:"isCloudflareIp"`
	ConnectMs      float64          `json:"connectMs"`
	HandshakeMs    float64          `json:"handshakeMs"`
	Negotiated     *TLSSummary      `json:"negotiated,omitempty"`
	Versions       []VersionSupport `json:"versions,omitempty"`
	Groups         []GroupSupport   `json:"groups,omitempty"`
	Ciphers        []CipherSupport  `json:"ciphers,omitempty"`
	Flags          []Flag           `json:"flags,omitempty"`
	Error          string           `json:"error,omitempty"`
}

func parseHostPort(in string, port int) (string, int) {
	in = strings.TrimSpace(in)
	if strings.Contains(in, "://") {
		if u, err := url.Parse(in); err == nil {
			in = u.Host
			if u.Port() == "" && u.Scheme == "http" && port == 0 {
				port = 80
			}
		}
	}
	in = strings.TrimSuffix(in, "/")
	if h, p, err := net.SplitHostPort(in); err == nil {
		if n, err := strconv.Atoi(p); err == nil && port == 0 {
			port = n
		}
		in = h
	}
	if port == 0 {
		port = 443
	}
	return strings.Trim(in, "[]"), port
}

type hsResult struct {
	state     *tls.ConnectionState
	remote    string
	connectMs float64
	hsMs      float64
	err       error
}

func handshake(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) hsResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var r hsResult
	t0 := time.Now()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		r.err = err
		return r
	}
	defer raw.Close()
	r.connectMs = ms(t0, time.Now())
	r.remote = raw.RemoteAddr().String()
	t1 := time.Now()
	tc := tls.Client(raw, cfg)
	err = tc.HandshakeContext(ctx)
	r.hsMs = ms(t1, time.Now())
	st := tc.ConnectionState()
	r.state = &st
	r.err = err
	return r
}

// InspectTLS performs a handshake and optional scans.
func InspectTLS(ctx context.Context, spec TLSSpec) *TLSResult {
	host, port := parseHostPort(spec.Host, spec.Port)
	spec.Host, spec.Port = host, port
	if spec.TimeoutMs <= 0 {
		spec.TimeoutMs = 10000
	}
	timeout := time.Duration(spec.TimeoutMs) * time.Millisecond
	sni := firstNonEmpty(spec.SNI, host)
	if net.ParseIP(sni) != nil {
		sni = "" // no SNI for IP literals
	}
	res := &TLSResult{Spec: spec, StartedAt: time.Now(), Host: host, Port: port, SNI: sni}
	if host == "" {
		res.Error = "host is required"
		return res
	}

	ip := strings.Trim(spec.ResolveIP, "[]")
	if ip == "" {
		if net.ParseIP(host) != nil {
			ip = host
		} else {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				res.Error = "DNS: " + err.Error()
				return res
			}
			for _, a := range addrs {
				res.ResolvedIPs = append(res.ResolvedIPs, a.IP.String())
			}
			ip = pickIP(res.ResolvedIPs)
		}
	}
	res.IP = ip
	res.IsCloudflareIP = IsCloudflareIP(ip)
	addr := net.JoinHostPort(ip, strconv.Itoa(port))

	base := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, NextProtos: spec.ALPN}
	if len(base.NextProtos) == 0 {
		base.NextProtos = []string{"h2", "http/1.1"}
	}
	if spec.ClientCert != "" {
		pair, err := tls.LoadX509KeyPair(spec.ClientCert, firstNonEmpty(spec.ClientKey, spec.ClientCert))
		if err != nil {
			res.Error = "client certificate: " + err.Error()
			return res
		}
		base.Certificates = []tls.Certificate{pair}
	}

	hs := handshake(ctx, addr, base, timeout)
	res.ConnectMs, res.HandshakeMs = hs.connectMs, hs.hsMs
	if hs.err != nil {
		res.Error = hs.err.Error()
		if hs.state != nil && len(hs.state.PeerCertificates) > 0 {
			res.Negotiated = summariseTLS(hs.state, firstNonEmpty(sni, host), true, true)
		}
		res.Flags = tlsFlags(res)
		return res
	}
	res.Negotiated = summariseTLS(hs.state, firstNonEmpty(sni, host), true, true)

	if spec.ScanVersions {
		res.Versions = scanVersions(ctx, addr, base, timeout)
		res.Groups = scanGroups(ctx, addr, base, timeout)
	}
	if spec.ScanCiphers {
		res.Ciphers = scanCiphers(ctx, addr, base, timeout)
	}
	res.Flags = tlsFlags(res)
	return res
}

func pickIP(ips []string) string {
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			return s
		}
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

func allTLS12Suites() (ids []uint16) {
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		ids = append(ids, c.ID)
	}
	return ids
}

func scanVersions(ctx context.Context, addr string, base *tls.Config, timeout time.Duration) []VersionSupport {
	versions := []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}
	out := make([]VersionSupport, len(versions))
	var wg sync.WaitGroup
	for i, v := range versions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := base.Clone()
			cfg.MinVersion, cfg.MaxVersion = v, v
			if v < tls.VersionTLS13 {
				cfg.CipherSuites = allTLS12Suites()
			}
			r := handshake(ctx, addr, cfg, timeout)
			vs := VersionSupport{Version: tls.VersionName(v)}
			if r.err == nil && r.state != nil && r.state.Version == v {
				vs.Supported = true
				vs.Cipher = tls.CipherSuiteName(r.state.CipherSuite)
				if r.state.CurveID != 0 {
					vs.KeyExchange = r.state.CurveID.String()
				}
			} else if r.err != nil {
				vs.Error = shortTLSErr(r.err)
			}
			out[i] = vs
		}()
	}
	wg.Wait()
	return out
}

func scanGroups(ctx context.Context, addr string, base *tls.Config, timeout time.Duration) []GroupSupport {
	groups := []struct {
		id tls.CurveID
		pq bool
	}{
		{tls.X25519MLKEM768, true}, {tls.X25519, false}, {tls.CurveP256, false}, {tls.CurveP384, false}, {tls.CurveP521, false},
	}
	out := make([]GroupSupport, len(groups))
	var wg sync.WaitGroup
	for i, g := range groups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := base.Clone()
			cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
			cfg.CurvePreferences = []tls.CurveID{g.id}
			r := handshake(ctx, addr, cfg, timeout)
			out[i] = GroupSupport{Group: g.id.String(), PostQuantum: g.pq,
				Supported: r.err == nil && r.state != nil && r.state.CurveID == g.id}
		}()
	}
	wg.Wait()
	return out
}

func scanCiphers(ctx context.Context, addr string, base *tls.Config, timeout time.Duration) []CipherSupport {
	type suite struct {
		id       uint16
		name     string
		insecure bool
	}
	var suites []suite
	for _, c := range tls.CipherSuites() {
		if !onlyTLS13(c.SupportedVersions) {
			suites = append(suites, suite{c.ID, c.Name, false})
		}
	}
	for _, c := range tls.InsecureCipherSuites() {
		if !onlyTLS13(c.SupportedVersions) {
			suites = append(suites, suite{c.ID, c.Name, true})
		}
	}
	out := make([]CipherSupport, len(suites))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, s := range suites {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cfg := base.Clone()
			cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
			cfg.CipherSuites = []uint16{s.id}
			r := handshake(ctx, addr, cfg, timeout)
			out[i] = CipherSupport{Name: s.name, Insecure: s.insecure,
				Supported: r.err == nil && r.state != nil && r.state.CipherSuite == s.id}
		}()
	}
	wg.Wait()
	return out
}

func onlyTLS13(vs []uint16) bool {
	return len(vs) == 1 && vs[0] == tls.VersionTLS13
}

func shortTLSErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, "tls: "); i >= 0 {
		return s[i:]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

var universalSSLIssuers = []string{"Google Trust Services", "Let's Encrypt", "SSL Corporation", "Sectigo", "DigiCert", "Cloudflare"}

func tlsFlags(r *TLSResult) []Flag {
	var f []Flag
	add := func(level, format string, a ...any) {
		f = append(f, Flag{Level: level, Text: fmt.Sprintf(format, a...)})
	}
	if r.Error != "" {
		add("bad", "Handshake failed: %s", shortTLSErr(fmt.Errorf("%s", r.Error)))
	}
	if r.IsCloudflareIP {
		add("info", "Cloudflare IP %s", r.IP)
	}
	n := r.Negotiated
	if n != nil {
		if n.Verified {
			add("ok", "Chain trusted")
		} else if n.VerifyError != "" {
			add("bad", "Not trusted: %s", n.VerifyError)
		}
		switch n.Version {
		case "TLS 1.3":
			add("ok", "TLS 1.3")
		case "TLS 1.2":
			add("info", "TLS 1.2")
		case "":
		default:
			add("warn", "%s negotiated", n.Version)
		}
		if strings.Contains(n.KeyExchange, "MLKEM") {
			add("ok", "Post-quantum key agreement (%s)", n.KeyExchange)
		}
		if n.OCSPStapled {
			add("ok", "OCSP stapled")
		}
		if len(n.Chain) > 0 {
			leaf := n.Chain[0]
			switch {
			case leaf.DaysLeft < 0:
				add("bad", "Certificate expired %d days ago", -leaf.DaysLeft)
			case leaf.DaysLeft < 14:
				add("bad", "Certificate expires in %d days", leaf.DaysLeft)
			case leaf.DaysLeft < 30:
				add("warn", "Certificate expires in %d days", leaf.DaysLeft)
			default:
				add("ok", "Valid %d more days", leaf.DaysLeft)
			}
			if leaf.MatchesHost != nil && !*leaf.MatchesHost {
				add("bad", "Certificate does not cover %s", firstNonEmpty(r.SNI, r.Host))
			}
			if leaf.OriginCA {
				add("warn", "Cloudflare Origin CA certificate (only trusted by Cloudflare edge)")
			}
			if leaf.SelfSigned {
				add("warn", "Self-signed certificate")
			}
			for _, iss := range universalSSLIssuers {
				if contains(leaf.IssuerOrg, iss) || contains(leaf.IssuerCN, iss) {
					add("info", "Issuer: %s", firstNonEmpty(leaf.IssuerOrg, leaf.IssuerCN))
					break
				}
			}
		}
	}
	for _, v := range r.Versions {
		if v.Supported && (v.Version == "TLS 1.0" || v.Version == "TLS 1.1") {
			add("warn", "%s still accepted", v.Version)
		}
	}
	for _, g := range r.Groups {
		if g.PostQuantum && g.Supported && (n == nil || !strings.Contains(n.KeyExchange, "MLKEM")) {
			add("ok", "Post-quantum %s supported", g.Group)
		}
	}
	weak := 0
	for _, c := range r.Ciphers {
		if c.Supported && c.Insecure {
			weak++
		}
	}
	if weak > 0 {
		add("warn", "%d weak cipher suite(s) accepted", weak)
	}
	return f
}
