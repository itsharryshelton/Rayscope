// Package probe implements the network checks: HTTP requests with full
// tracing, TLS inspection, DNS lookups, WAF/403 matrices and edge-vs-origin
// comparisons. It has no knowledge of storage or UI.
package probe

import "time"

// Header is an ordered name/value pair. Slices of Header preserve order and
// allow duplicates, unlike http.Header.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RequestSpec describes one HTTP request to make.
type RequestSpec struct {
	Name            string   `json:"name,omitempty" jsonschema:"optional label for the request"`
	Method          string   `json:"method,omitempty" jsonschema:"HTTP method, default GET"`
	URL             string   `json:"url" jsonschema:"absolute URL including scheme"`
	Headers         []Header `json:"headers,omitempty" jsonschema:"request headers in order; a Host header overrides the Host sent"`
	Body            string   `json:"body,omitempty" jsonschema:"request body"`
	ResolveIP       string   `json:"resolveIp,omitempty" jsonschema:"connect to this IP instead of DNS for the URL host (like curl --resolve); use to hit an origin directly or pin an edge IP"`
	SNI             string   `json:"sni,omitempty" jsonschema:"override the TLS SNI server name"`
	HTTPVersion     string   `json:"httpVersion,omitempty" jsonschema:"auto, 1.1, 2 or 3 (HTTP/3 over QUIC)"`
	TLSProfile      string   `json:"tlsProfile,omitempty" jsonschema:"client TLS fingerprint: go (default, Go crypto/tls) or a browser ClientHello: chrome firefox safari ios edge. Browser profiles only work against the active customer's zones and not with HTTP/3"`
	FollowRedirects bool     `json:"followRedirects,omitempty" jsonschema:"follow 3xx redirects like curl -L"`
	MaxRedirects    int      `json:"maxRedirects,omitempty" jsonschema:"redirect limit, default 10"`
	Insecure        bool     `json:"insecure,omitempty" jsonschema:"skip TLS certificate verification like curl -k"`
	TimeoutMs       int      `json:"timeoutMs,omitempty" jsonschema:"overall timeout per hop in ms, default 20000"`
	Proxy           string   `json:"proxy,omitempty" jsonschema:"proxy URL e.g. http://127.0.0.1:8080"`
	ClientCert      string   `json:"clientCert,omitempty" jsonschema:"path to PEM client certificate for mTLS"`
	ClientKey       string   `json:"clientKey,omitempty" jsonschema:"path to PEM client key for mTLS"`
	MaxBodyBytes    int      `json:"maxBodyBytes,omitempty" jsonschema:"max raw body bytes to read, default 1 MiB"`
}

// Timing holds phase durations in milliseconds.
type Timing struct {
	DNSMs       float64 `json:"dnsMs"`
	ConnectMs   float64 `json:"connectMs"`
	TLSMs       float64 `json:"tlsMs"`
	WaitMs      float64 `json:"waitMs"`      // request written -> first byte
	TransferMs  float64 `json:"transferMs"`  // first byte -> body done
	FirstByteMs float64 `json:"firstByteMs"` // start -> first byte (TTFB)
	TotalMs     float64 `json:"totalMs"`
}

// CertInfo summarises one X.509 certificate.
type CertInfo struct {
	Subject     string    `json:"subject"`
	CommonName  string    `json:"commonName"`
	Issuer      string    `json:"issuer"`
	IssuerCN    string    `json:"issuerCN"`
	IssuerOrg   string    `json:"issuerOrg"`
	SANs        []string  `json:"sans,omitempty"`
	SANCount    int       `json:"sanCount"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	DaysLeft    int       `json:"daysLeft"`
	Serial      string    `json:"serial"`
	SigAlg      string    `json:"sigAlg"`
	KeyType     string    `json:"keyType"`
	SHA256      string    `json:"sha256"`
	IsCA        bool      `json:"isCA"`
	SelfSigned  bool      `json:"selfSigned"`
	OriginCA    bool      `json:"originCA,omitempty"` // Cloudflare Origin CA issued
	OCSPServers []string  `json:"ocspServers,omitempty"`
	IssuerURLs  []string  `json:"issuerUrls,omitempty"`
	PEM         string    `json:"pem,omitempty"`
	MatchesHost *bool     `json:"matchesHost,omitempty"`
}

// TLSSummary is the TLS state of a completed HTTP connection.
type TLSSummary struct {
	Version     string     `json:"version"`
	Cipher      string     `json:"cipher"`
	KeyExchange string     `json:"keyExchange,omitempty"`
	ALPN        string     `json:"alpn,omitempty"`
	ServerName  string     `json:"serverName,omitempty"`
	Resumed     bool       `json:"resumed,omitempty"`
	OCSPStapled bool       `json:"ocspStapled"`
	SCTCount    int        `json:"sctCount"`
	Verified    bool       `json:"verified"`
	VerifyError string     `json:"verifyError,omitempty"`
	Chain       []CertInfo `json:"chain,omitempty"`
	// Client is the fingerprint of the ClientHello this tool sent (JA4/JA3).
	Client *ClientFingerprint `json:"client,omitempty"`
}

// Flag is a short observation about a response, rendered as a coloured chip.
type Flag struct {
	Level string `json:"level"` // ok | info | warn | bad
	Text  string `json:"text"`
}

// KeyHeader is a response header worth highlighting, with an explanation.
type KeyHeader struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Category string `json:"category"` // edge | cache | security | origin | perf
	Note     string `json:"note,omitempty"`
}

// BlockInfo describes a detected block, challenge or edge error.
type BlockInfo struct {
	Blocked bool   `json:"blocked"`
	Vendor  string `json:"vendor,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Code    string `json:"code,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Source  string `json:"source,omitempty"` // edge | origin | unknown
}

// Detection is everything inferred from a response.
type Detection struct {
	CDN         string      `json:"cdn,omitempty"`      // primary edge vendor
	Stack       []string    `json:"stack,omitempty"`    // all vendors/platforms seen, edge first
	Evidence    []string    `json:"evidence,omitempty"` // why CDN was chosen
	Server      string      `json:"server,omitempty"`
	RayID       string      `json:"rayId,omitempty"`
	Colo        string      `json:"colo,omitempty"`     // IATA code of edge location
	ColoName    string      `json:"coloName,omitempty"` // city, country
	CacheStatus string      `json:"cacheStatus,omitempty"`
	RequestID   string      `json:"requestId,omitempty"` // vendor request id (x-amz-cf-id etc)
	Block       *BlockInfo  `json:"block,omitempty"`
	KeyHeaders  []KeyHeader `json:"keyHeaders,omitempty"`
	Flags       []Flag      `json:"flags,omitempty"`
	// Server-Timing metrics, and Cloudflare's edge/origin/RTT split from them.
	ServerTiming []ServerTimingEntry `json:"serverTiming,omitempty"`
	CFTiming     *CFTiming           `json:"cfTiming,omitempty"`
}

// Hop is one request/response in a (possibly redirected) exchange.
type Hop struct {
	URL            string      `json:"url"`
	Method         string      `json:"method"`
	RequestHeaders []Header    `json:"requestHeaders"`
	Status         int         `json:"status"`
	StatusText     string      `json:"statusText"`
	Proto          string      `json:"proto"`
	Headers        []Header    `json:"headers"`
	RemoteAddr     string      `json:"remoteAddr,omitempty"`
	RemoteIP       string      `json:"remoteIp,omitempty"`
	RemoteIsCF     bool        `json:"remoteIsCloudflare"`
	ResolvedIPs    []string    `json:"resolvedIps,omitempty"`
	ResolvedBy     string      `json:"resolvedBy,omitempty"` // dns | override | reused | proxy
	ConnReused     bool        `json:"connReused"`
	TLS            *TLSSummary `json:"tls,omitempty"`
	Timing         Timing      `json:"timing"`
	ContentType    string      `json:"contentType,omitempty"`
	Encoding       string      `json:"encoding,omitempty"`
	WireBytes      int64       `json:"wireBytes"`
	BodyBytes      int64       `json:"bodyBytes"`
	BodyTruncated  bool        `json:"bodyTruncated,omitempty"`
	BodyIsText     bool        `json:"bodyIsText"`
	Body           string      `json:"body,omitempty"`
	BodyNote       string      `json:"bodyNote,omitempty"`
	Location       string      `json:"location,omitempty"`
	Detect         Detection   `json:"detect"`
	Error          string      `json:"error,omitempty"`
}

// RequestResult is the full outcome of a RequestSpec.
type RequestResult struct {
	Spec      RequestSpec `json:"spec"`
	StartedAt time.Time   `json:"startedAt"`
	Hops      []Hop       `json:"hops"`
	Error     string      `json:"error,omitempty"`
	Curl      string      `json:"curl,omitempty"`
	// RedirectLoop is set when following redirects revisited a URL, or a
	// single response redirects to itself.
	RedirectLoop *RedirectLoop `json:"redirectLoop,omitempty"`
}

// Final returns the last hop, or nil.
func (r *RequestResult) Final() *Hop {
	if r == nil || len(r.Hops) == 0 {
		return nil
	}
	return &r.Hops[len(r.Hops)-1]
}
