// Package view converts full results into compact, agent-friendly shapes:
// every field an engineer needs, with bodies clipped and noise removed.
package view

import (
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

// Cert is a trimmed certificate.
type Cert struct {
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	NotAfter string   `json:"notAfter"`
	DaysLeft int      `json:"daysLeft"`
	KeyType  string   `json:"keyType"`
	SANs     []string `json:"sans,omitempty"`
	SANCount int      `json:"sanCount"`
	OriginCA bool     `json:"cloudflareOriginCA,omitempty"`
	Matches  *bool    `json:"matchesHost,omitempty"`
}

// TLS is a trimmed TLS summary.
type TLS struct {
	Version     string `json:"version"`
	Cipher      string `json:"cipher"`
	KeyExchange string `json:"keyExchange,omitempty"`
	ALPN        string `json:"alpn,omitempty"`
	SNI         string `json:"sni,omitempty"`
	Verified    bool   `json:"verified"`
	VerifyError string `json:"verifyError,omitempty"`
	OCSPStapled bool   `json:"ocspStapled,omitempty"`
	Leaf        *Cert  `json:"leaf,omitempty"`
	ChainLength int    `json:"chainLength"`
	// Client is what this tool sent: TLS profile, JA4, JA3 (and HTTP/2 fingerprint).
	Client *probe.ClientFingerprint `json:"client,omitempty"`
}

// Hop is one response.
type Hop struct {
	URL         string           `json:"url"`
	Method      string           `json:"method"`
	Status      int              `json:"status"`
	Proto       string           `json:"proto,omitempty"`
	RemoteIP    string           `json:"remoteIp,omitempty"`
	RemoteIsCF  bool             `json:"remoteIsCloudflare"`
	ResolvedBy  string           `json:"resolvedBy,omitempty"`
	ResolvedIPs []string         `json:"resolvedIps,omitempty"`
	CDN         string           `json:"cdn,omitempty"`
	Stack       []string         `json:"stack,omitempty"`
	Server      string           `json:"server,omitempty"`
	RayID       string           `json:"rayId,omitempty"`
	Colo        string           `json:"colo,omitempty"`
	ColoName    string           `json:"coloName,omitempty"`
	CacheStatus string           `json:"cacheStatus,omitempty"`
	RequestID   string           `json:"vendorRequestId,omitempty"`
	Block       *probe.BlockInfo `json:"block,omitempty"`
	Flags       []string         `json:"flags,omitempty"`
	Headers     []probe.Header   `json:"headers"`
	ReqHeaders  []probe.Header   `json:"requestHeaders,omitempty"`
	TLS         *TLS             `json:"tls,omitempty"`
	Timing      probe.Timing     `json:"timing"`
	CFTiming    *probe.CFTiming  `json:"cfTiming,omitempty"` // Cloudflare Server-Timing: edge/origin/Worker ms, client RTT
	ContentType string           `json:"contentType,omitempty"`
	BodyBytes   int64            `json:"bodyBytes"`
	Body        string           `json:"body,omitempty"`
	BodyNote    string           `json:"bodyNote,omitempty"`
	Location    string           `json:"location,omitempty"`
	Error       string           `json:"error,omitempty"`
}

// Request is a compact request result.
type Request struct {
	HistoryID string `json:"historyId,omitempty"`
	Error     string `json:"error,omitempty"`
	Curl      string `json:"curl,omitempty"`
	Hops      []Hop  `json:"hops"`
	// RedirectLoop: kind, cycle and likely cause when a redirect loop was found.
	RedirectLoop *probe.RedirectLoop `json:"redirectLoop,omitempty"`
}

// Options controls clipping.
type Options struct {
	BodyChars      int  // <0: no body, 0: default 2000
	RequestHeaders bool // include request headers
}

func (o Options) bodyLimit() int {
	if o.BodyChars == 0 {
		return 2000
	}
	return o.BodyChars
}

// FlagTexts renders flags as "[level] text".
func FlagTexts(fs []probe.Flag) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, "["+f.Level+"] "+f.Text)
	}
	return out
}

// CertOf trims a CertInfo.
func CertOf(c probe.CertInfo) *Cert {
	sans := c.SANs
	if len(sans) > 15 {
		sans = sans[:15]
	}
	return &Cert{Subject: c.CommonName, Issuer: firstNonEmpty(c.IssuerOrg+" / "+c.IssuerCN, c.Issuer), NotAfter: c.NotAfter.Format("2006-01-02"),
		DaysLeft: c.DaysLeft, KeyType: c.KeyType, SANs: sans, SANCount: c.SANCount, OriginCA: c.OriginCA, Matches: c.MatchesHost}
}

// TLSOf trims a TLSSummary.
func TLSOf(t *probe.TLSSummary) *TLS {
	if t == nil {
		return nil
	}
	v := &TLS{Version: t.Version, Cipher: t.Cipher, KeyExchange: t.KeyExchange, ALPN: t.ALPN, SNI: t.ServerName,
		Verified: t.Verified, VerifyError: t.VerifyError, OCSPStapled: t.OCSPStapled, ChainLength: len(t.Chain), Client: t.Client}
	if len(t.Chain) > 0 {
		v.Leaf = CertOf(t.Chain[0])
	}
	return v
}

// HopOf trims a Hop.
func HopOf(h probe.Hop, o Options) Hop {
	v := Hop{URL: h.URL, Method: h.Method, Status: h.Status, Proto: h.Proto, RemoteIP: h.RemoteIP, RemoteIsCF: h.RemoteIsCF, CFTiming: h.Detect.CFTiming,
		ResolvedBy: h.ResolvedBy, ResolvedIPs: h.ResolvedIPs, CDN: h.Detect.CDN, Stack: h.Detect.Stack, Server: h.Detect.Server,
		RayID: h.Detect.RayID, Colo: h.Detect.Colo, ColoName: h.Detect.ColoName, CacheStatus: h.Detect.CacheStatus,
		RequestID: h.Detect.RequestID, Block: h.Detect.Block, Flags: FlagTexts(h.Detect.Flags), Headers: h.Headers,
		TLS: TLSOf(h.TLS), Timing: h.Timing, ContentType: h.ContentType, BodyBytes: h.BodyBytes, BodyNote: h.BodyNote,
		Location: h.Location, Error: h.Error}
	if o.RequestHeaders {
		v.ReqHeaders = h.RequestHeaders
	}
	if lim := o.bodyLimit(); lim > 0 {
		v.Body = clip(h.Body, lim)
	}
	return v
}

// RequestOf trims a RequestResult.
func RequestOf(id string, r *probe.RequestResult, o Options) Request {
	v := Request{HistoryID: id, Error: r.Error, Curl: r.Curl, RedirectLoop: r.RedirectLoop}
	for _, h := range r.Hops {
		v.Hops = append(v.Hops, HopOf(h, o))
	}
	return v
}

// Matrix is a compact matrix result (rows without full header lists).
type Matrix struct {
	HistoryID string            `json:"historyId,omitempty"`
	Flags     []string          `json:"flags"`
	ByStatus  map[string]int    `json:"byStatus"`
	Rows      []probe.MatrixRow `json:"rows"`
}

// MatrixOf trims a matrix result.
func MatrixOf(id string, r *probe.MatrixResult) Matrix {
	v := Matrix{HistoryID: id, Flags: FlagTexts(r.Flags), ByStatus: r.ByStatus}
	for _, row := range r.Rows {
		row.Headers = nil
		v.Rows = append(v.Rows, row)
	}
	return v
}

// Compare is a compact comparison.
type Compare struct {
	HistoryID   string             `json:"historyId,omitempty"`
	Flags       []string           `json:"flags"`
	LabelA      string             `json:"labelA"`
	LabelB      string             `json:"labelB"`
	A           Request            `json:"a"`
	B           Request            `json:"b"`
	HeaderDiffs []probe.HeaderDiff `json:"headerDiffs"`
	SameHeaders int                `json:"sameHeaders"`
	BodySame    bool               `json:"bodySame"`
}

// CompareOf trims a comparison: only differing headers are listed.
func CompareOf(id string, r *probe.CompareResult) Compare {
	o := Options{BodyChars: 600}
	v := Compare{HistoryID: id, Flags: FlagTexts(r.Flags), LabelA: r.LabelA, LabelB: r.LabelB, BodySame: r.BodySame,
		A: RequestOf("", r.A, o), B: RequestOf("", r.B, o), HeaderDiffs: []probe.HeaderDiff{}}
	for i := range v.A.Hops {
		v.A.Hops[i].Headers = nil
	}
	for i := range v.B.Hops {
		v.B.Hops[i].Headers = nil
	}
	for _, d := range r.Headers {
		if d.State == "same" {
			v.SameHeaders++
		} else {
			v.HeaderDiffs = append(v.HeaderDiffs, d)
		}
	}
	return v
}

// TestResult is a compact suite test result.
type TestResult struct {
	Name    string           `json:"name"`
	Pass    bool             `json:"pass"`
	Skipped bool             `json:"skipped,omitempty"`
	Status  int              `json:"status"`
	CDN     string           `json:"cdn,omitempty"`
	RayID   string           `json:"rayId,omitempty"`
	Colo    string           `json:"colo,omitempty"`
	TotalMs float64          `json:"totalMs"`
	Error   string           `json:"error,omitempty"`
	Checks  []suite.Check    `json:"checks"`
	Block   *probe.BlockInfo `json:"block,omitempty"`
}

// SuiteRun is a compact suite run.
type SuiteRun struct {
	HistoryID  string       `json:"historyId,omitempty"`
	SuiteID    string       `json:"suiteId"`
	SuiteName  string       `json:"suiteName"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	Skipped    int          `json:"skipped"`
	DurationMs float64      `json:"durationMs"`
	Results    []TestResult `json:"results"`
}

// SuiteRunOf trims a run (drops full request results).
func SuiteRunOf(id string, r *suite.Run) SuiteRun {
	v := SuiteRun{HistoryID: id, SuiteID: r.SuiteID, SuiteName: r.SuiteName, Passed: r.Passed, Failed: r.Failed, Skipped: r.Skipped, DurationMs: r.DurationMs}
	for _, t := range r.Results {
		tr := TestResult{Name: t.Name, Pass: t.Pass, Skipped: t.Skipped, Status: t.Status, CDN: t.CDN, RayID: t.RayID, Colo: t.Colo, TotalMs: t.TotalMs, Error: t.Error, Checks: t.Checks}
		if t.Result != nil {
			if h := t.Result.Final(); h != nil {
				tr.Block = h.Detect.Block
			}
		}
		v.Results = append(v.Results, tr)
	}
	return v
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…[truncated]"
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" && s != " / " {
			return s
		}
	}
	return ""
}
