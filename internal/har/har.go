// Package har imports HAR 1.2 files as exported by Chrome, Edge and Firefox
// DevTools, sanitises them (see sanitise.go) and analyses every entry with
// the same CDN / Ray ID / block detection as a live request.
//
// Nothing secret survives Parse: credential headers and query values are
// redacted, request bodies are reduced to their type and size, response
// bodies are only scanned (small HTML/text ones, for block pages) and never
// kept, and cookies arrays, _initiator and _securityDetails are not decoded.
package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// Limits.
const (
	MaxBytes      = 50 << 20 // largest HAR accepted
	MaxEntries    = 5000     // entries beyond this are dropped (with a warning)
	MaxScanBody   = 64 << 10 // largest response body scanned for block pages
	DefaultSlowMs = 1000     // wait (server time to first byte) above this is "slow"
)

// Options tune the analysis.
type Options struct {
	SlowMs float64 `json:"slowMs,omitempty" jsonschema:"wait (time to first byte) in ms above which a request counts as slow; default 1000"`
}

// Result is a sanitised, analysed HAR file.
type Result struct {
	Name        string     `json:"name"`
	Creator     string     `json:"creator,omitempty"`
	Browser     string     `json:"browser,omitempty"`
	Version     string     `json:"version,omitempty"`
	ImportedAt  time.Time  `json:"importedAt"`
	StartedAt   *time.Time `json:"startedAt,omitempty"`
	DurationMs  float64    `json:"durationMs"`
	Pages       []Page     `json:"pages,omitempty"`
	TotalInFile int        `json:"totalInFile"`
	Truncated   bool       `json:"truncated,omitempty"`
	SlowMs      float64    `json:"slowMs"`
	Entries     []Entry    `json:"entries"`
	Summary     Summary    `json:"summary"`
	Redactions  Redactions `json:"redactions"`
	Warnings    []string   `json:"warnings,omitempty"`
}

// Page is a HAR page (one navigation).
type Page struct {
	ID        string     `json:"id"`
	Title     string     `json:"title,omitempty"`
	StartedAt *time.Time `json:"startedAt,omitempty"`
}

// Redactions counts what sanitising removed.
type Redactions struct {
	Headers  int `json:"headers"`  // header values redacted
	URLs     int `json:"urls"`     // URLs with credentials or sensitive query values
	PostData int `json:"postData"` // request bodies dropped
	Bodies   int `json:"bodies"`   // response bodies dropped
	Cookies  int `json:"cookies"`  // cookies arrays dropped
}

// Entry is one sanitised request/response.
type Entry struct {
	Index           int              `json:"i"` // 1-based position in the file
	Page            string           `json:"page,omitempty"`
	StartedAt       *time.Time       `json:"startedAt,omitempty"`
	Method          string           `json:"method"`
	URL             string           `json:"url"`
	Host            string           `json:"host"`
	HTTPVersion     string           `json:"httpVersion,omitempty"`
	Status          int              `json:"status"` // 0 = no response (failed, blocked by client, cancelled)
	StatusText      string           `json:"statusText,omitempty"`
	MimeType        string           `json:"mimeType,omitempty"`
	ResourceType    string           `json:"resourceType,omitempty"`
	RequestHeaders  []probe.Header   `json:"requestHeaders,omitempty"`
	ResponseHeaders []probe.Header   `json:"responseHeaders,omitempty"`
	PostData        *PostData        `json:"postData,omitempty"`
	BodySize        int64            `json:"bodySize"`
	TransferSize    int64            `json:"transferSize,omitempty"`
	ServerIP        string           `json:"serverIp,omitempty"`
	ServerIsCF      bool             `json:"serverIsCloudflare,omitempty"`
	Timings         Timings          `json:"timings"`
	CDN             string           `json:"cdn,omitempty"`
	Server          string           `json:"server,omitempty"`
	RayID           string           `json:"rayId,omitempty"`
	Colo            string           `json:"colo,omitempty"`
	CacheStatus     string           `json:"cacheStatus,omitempty"`
	Mitigated       string           `json:"mitigated,omitempty"`
	Block           *probe.BlockInfo `json:"block,omitempty"`
	Title           string           `json:"title,omitempty"` // <title> of an error / block page only
	RedirectURL     string           `json:"redirectUrl,omitempty"`
	Error           string           `json:"error,omitempty"` // browser error, e.g. net::ERR_BLOCKED_BY_CLIENT
	FromCache       string           `json:"fromCache,omitempty"`
	Slow            bool             `json:"slow,omitempty"`
	Redacted        bool             `json:"redacted,omitempty"` // a secret was removed from this entry
}

// PostData describes a request body without its content.
type PostData struct {
	MimeType string `json:"mimeType,omitempty"`
	Size     int64  `json:"size"`
}

// Timings are HAR phase durations in ms (absent phases are 0). SSL is part
// of Connect, as in the HAR spec.
type Timings struct {
	Blocked float64 `json:"blocked"`
	DNS     float64 `json:"dns"`
	Connect float64 `json:"connect"`
	SSL     float64 `json:"ssl"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
	Total   float64 `json:"total"`
}

// Summary aggregates the entries. Index lists hold Entry.Index values.
type Summary struct {
	Requests      int            `json:"requests"`
	ByStatus      map[string]int `json:"byStatus"` // "0" = no response
	Hosts         []HostCount    `json:"hosts"`
	CDNs          map[string]int `json:"cdns,omitempty"`
	Blocked       []int          `json:"blocked,omitempty"` // blocked or challenged
	Challenged    int            `json:"challenged"`
	OriginErrors  []int          `json:"originErrors,omitempty"` // Cloudflare 52x / 530
	Errors        []int          `json:"errors,omitempty"`       // no response, or other 5xx
	Slow          []int          `json:"slow,omitempty"`
	Rays          []RayRef       `json:"rays,omitempty"`
	CloudflareIPs int            `json:"cloudflareIps"` // entries served from a Cloudflare IP
	TransferBytes int64          `json:"transferBytes"`
}

// HostCount is per-host traffic.
type HostCount struct {
	Host       string `json:"host"`
	Requests   int    `json:"requests"`
	CDN        string `json:"cdn,omitempty"`
	Cloudflare bool   `json:"cloudflare,omitempty"`
	Blocked    int    `json:"blocked,omitempty"`
	Errors     int    `json:"errors,omitempty"`
}

// RayRef is one Cloudflare Ray ID and the entries that carried it.
type RayRef struct {
	RayID   string `json:"rayId"`
	Colo    string `json:"colo,omitempty"`
	Entries []int  `json:"entries"`
}

// ---- raw HAR (only the fields we read; everything else is never decoded) ----

// num tolerates numbers written as numbers, strings or null.
type num float64

func (n *num) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		*n = num(f)
	}
	return nil
}

// str tolerates strings written as other JSON scalars, and drops control
// characters (other than tab and newline) so imported text can't drive a
// terminal.
type str string

func (s *str) UnmarshalJSON(b []byte) error {
	var v any
	if json.Unmarshal(b, &v) != nil || v == nil {
		return nil
	}
	switch t := v.(type) {
	case string:
		*s = str(stripControl(t))
	case float64, bool:
		*s = str(fmt.Sprint(t))
	}
	return nil
}

func isControl(r rune) bool {
	return (r < 0x20 && r != '\t' && r != '\n') || (r >= 0x7f && r <= 0x9f)
}

func stripControl(s string) string {
	if strings.IndexFunc(s, isControl) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isControl(r) {
			return -1
		}
		return r
	}, s)
}

type rawNV struct {
	Name  str `json:"name"`
	Value str `json:"value"`
}

type rawCreator struct {
	Name    str `json:"name"`
	Version str `json:"version"`
}

type rawHAR struct {
	Log *struct {
		Version str         `json:"version"`
		Creator *rawCreator `json:"creator"`
		Browser *rawCreator `json:"browser"`
		Pages   []struct {
			ID              str `json:"id"`
			Title           str `json:"title"`
			StartedDateTime str `json:"startedDateTime"`
		} `json:"pages"`
		Entries []rawEntry `json:"entries"`
	} `json:"log"`
}

type rawEntry struct {
	Pageref         str `json:"pageref"`
	StartedDateTime str `json:"startedDateTime"`
	Time            num `json:"time"`
	Request         struct {
		Method      str             `json:"method"`
		URL         str             `json:"url"`
		HTTPVersion str             `json:"httpVersion"`
		Headers     []rawNV         `json:"headers"`
		Cookies     json.RawMessage `json:"cookies"` // only checked for presence
		BodySize    num             `json:"bodySize"`
		PostData    *struct {
			MimeType str             `json:"mimeType"`
			Text     str             `json:"text"`
			Params   json.RawMessage `json:"params"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status      num             `json:"status"`
		StatusText  str             `json:"statusText"`
		HTTPVersion str             `json:"httpVersion"`
		Headers     []rawNV         `json:"headers"`
		Cookies     json.RawMessage `json:"cookies"`
		Content     struct {
			Size     num `json:"size"`
			MimeType str `json:"mimeType"`
			Text     str `json:"text"`
			Encoding str `json:"encoding"`
		} `json:"content"`
		RedirectURL  str `json:"redirectURL"`
		TransferSize num `json:"_transferSize"`
		Error        str `json:"_error"`
	} `json:"response"`
	Timings struct {
		Blocked num `json:"blocked"`
		DNS     num `json:"dns"`
		Connect num `json:"connect"`
		Send    num `json:"send"`
		Wait    num `json:"wait"`
		Receive num `json:"receive"`
		SSL     num `json:"ssl"`
	} `json:"timings"`
	ServerIPAddress str `json:"serverIPAddress"`
	ResourceType    str `json:"_resourceType"`
	FromCache       str `json:"_fromCache"`
}

// Parse decodes, sanitises and analyses a HAR file. name is a display name
// (usually the file name).
func Parse(data []byte, name string, opt Options) (*Result, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("HAR is %.1f MB; the limit is %d MB — export fewer requests (filter the Network panel) and try again", float64(len(data))/(1<<20), MaxBytes>>20)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("empty file")
	}
	var raw rawHAR
	typeWarning := ""
	if err := json.Unmarshal(data, &raw); err != nil {
		var te *json.UnmarshalTypeError
		if !errors.As(err, &te) {
			return nil, fmt.Errorf("not a HAR file: %v", err)
		}
		typeWarning = "some fields had unexpected types and were skipped (" + te.Field + ")"
	}
	if raw.Log == nil {
		return nil, errors.New("not a HAR file: no \"log\" object")
	}
	if opt.SlowMs <= 0 {
		opt.SlowMs = DefaultSlowMs
	}
	res := &Result{Name: cleanName(name), Version: string(raw.Log.Version), ImportedAt: time.Now(), SlowMs: opt.SlowMs,
		TotalInFile: len(raw.Log.Entries), Entries: []Entry{}}
	if typeWarning != "" {
		res.Warnings = append(res.Warnings, typeWarning)
	}
	if c := raw.Log.Creator; c != nil {
		res.Creator = strings.TrimSpace(string(c.Name) + " " + string(c.Version))
	}
	if b := raw.Log.Browser; b != nil {
		res.Browser = strings.TrimSpace(string(b.Name) + " " + string(b.Version))
	}
	for _, p := range raw.Log.Pages {
		res.Pages = append(res.Pages, Page{ID: string(p.ID), Title: ScrubText(string(p.Title)), StartedAt: parseTime(string(p.StartedDateTime))})
	}
	entries := raw.Log.Entries
	if len(entries) > MaxEntries {
		res.Truncated = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("the file has %d entries; only the first %d were imported", len(entries), MaxEntries))
		entries = entries[:MaxEntries]
	}
	if len(entries) == 0 {
		res.Warnings = append(res.Warnings, "the HAR has no entries — record with the Network panel open, then export")
	}
	for i := range entries {
		res.Entries = append(res.Entries, analyse(&entries[i], i+1, opt, &res.Redactions))
		entries[i] = rawEntry{} // release bodies as we go
	}
	res.summarise()
	return res, nil
}

func cleanName(n string) string {
	n = strings.TrimSpace(n)
	if i := strings.LastIndexAny(n, `/\`); i >= 0 {
		n = n[i+1:]
	}
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, n)
	if r := []rune(n); len(r) > 120 {
		n = string(r[:120])
	}
	if n == "" {
		n = "import.har"
	}
	return n
}

func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}

func ms(n num) float64 {
	if n < 0 {
		return 0
	}
	return float64(n)
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func analyse(re *rawEntry, idx int, opt Options, red *Redactions) Entry {
	e := Entry{
		Index:        idx,
		Page:         string(re.Pageref),
		StartedAt:    parseTime(string(re.StartedDateTime)),
		Method:       strings.ToUpper(strings.TrimSpace(string(re.Request.Method))),
		HTTPVersion:  string(re.Response.HTTPVersion),
		Status:       int(re.Response.Status),
		StatusText:   string(re.Response.StatusText),
		MimeType:     string(re.Response.Content.MimeType),
		ResourceType: string(re.ResourceType),
		BodySize:     int64(re.Response.Content.Size),
		TransferSize: int64(re.Response.TransferSize),
		Error:        string(re.Response.Error),
		FromCache:    string(re.FromCache),
		Timings: Timings{
			Blocked: ms(re.Timings.Blocked), DNS: ms(re.Timings.DNS), Connect: ms(re.Timings.Connect), SSL: ms(re.Timings.SSL),
			Send: ms(re.Timings.Send), Wait: ms(re.Timings.Wait), Receive: ms(re.Timings.Receive), Total: ms(re.Time),
		},
	}
	if e.HTTPVersion == "" {
		e.HTTPVersion = string(re.Request.HTTPVersion)
	}
	if e.Method == "" {
		e.Method = "GET"
	}
	if e.BodySize < 0 {
		e.BodySize = 0
	}
	if e.TransferSize < 0 {
		e.TransferSize = 0
	}

	rawURL := string(re.Request.URL)
	e.URL = RedactURL(rawURL)
	if e.URL != rawURL {
		red.URLs++
		e.Redacted = true
	}
	if u, err := url.Parse(e.URL); err == nil {
		e.Host = strings.ToLower(u.Hostname())
	}
	if r := string(re.Response.RedirectURL); r != "" {
		e.RedirectURL = RedactURL(r)
	}

	e.RequestHeaders = sanitiseHeaders(re.Request.Headers, red, &e.Redacted)
	e.ResponseHeaders = sanitiseHeaders(re.Response.Headers, red, &e.Redacted)
	if hasItems(re.Request.Cookies) || hasItems(re.Response.Cookies) {
		red.Cookies++
		e.Redacted = true
	}
	if pd := re.Request.PostData; pd != nil {
		size := int64(len(pd.Text))
		if size == 0 && re.Request.BodySize > 0 {
			size = int64(re.Request.BodySize)
		}
		e.PostData = &PostData{MimeType: string(pd.MimeType), Size: size}
		if pd.Text != "" || hasItems(pd.Params) {
			red.PostData++
			e.Redacted = true
		}
	}

	ip := strings.Trim(strings.TrimSpace(string(re.ServerIPAddress)), "[]")
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		ip = ip[:i]
	}
	e.ServerIP = ip
	e.ServerIsCF = ip != "" && probe.IsCloudflareIP(ip)

	// Block-page scan on small HTML / text bodies only; the body is not kept.
	body := scanBody(re)
	if re.Response.Content.Text != "" {
		red.Bodies++
	}
	d := probe.Detect(e.Status, e.ResponseHeaders, body, ip)
	e.CDN, e.Server, e.RayID, e.Colo, e.CacheStatus = d.CDN, d.Server, d.RayID, d.Colo, d.CacheStatus
	e.Block = d.Block
	e.Mitigated = header(e.ResponseHeaders, "cf-mitigated")
	if body != "" && (e.Status >= 400 || (e.Block != nil && e.Block.Blocked)) {
		if m := reTitle.FindStringSubmatch(body); m != nil {
			t := strings.Join(strings.Fields(html.UnescapeString(m[1])), " ")
			if r := []rune(t); len(r) > 120 {
				t = string(r[:120]) + "…"
			}
			e.Title = ScrubText(t)
		}
	}
	e.Slow = e.Timings.Wait > opt.SlowMs
	return e
}

func hasItems(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 2 && t[0] == '['
}

func sanitiseHeaders(in []rawNV, red *Redactions, flagged *bool) []probe.Header {
	if len(in) == 0 {
		return nil
	}
	out := make([]probe.Header, 0, len(in))
	for _, h := range in {
		n, v := string(h.Name), string(h.Value)
		sv := SanitiseHeader(n, v)
		if sv != v {
			red.Headers++
			*flagged = true
		}
		out = append(out, probe.Header{Name: n, Value: sv})
	}
	return out
}

func header(hs []probe.Header, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// scanBody returns the response body when it is small HTML or text, for block
// detection; otherwise "".
func scanBody(re *rawEntry) string {
	c := re.Response.Content
	if c.Text == "" {
		return ""
	}
	mt := strings.ToLower(string(c.MimeType))
	if mt == "" {
		for _, h := range re.Response.Headers {
			if strings.EqualFold(string(h.Name), "content-type") {
				mt = strings.ToLower(string(h.Value))
			}
		}
	}
	if !strings.HasPrefix(mt, "text/") && !strings.HasPrefix(mt, "application/xhtml") {
		return ""
	}
	text := string(c.Text)
	if strings.EqualFold(string(c.Encoding), "base64") {
		if len(text) > MaxScanBody*4/3+4 {
			return ""
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil {
			return ""
		}
		text = string(b)
	}
	if len(text) > MaxScanBody {
		return ""
	}
	return text
}

func (r *Result) summarise() {
	s := Summary{Requests: len(r.Entries), ByStatus: map[string]int{}, CDNs: map[string]int{}}
	hosts := map[string]*HostCount{}
	var hostOrder []string
	rays := map[string]*RayRef{}
	var rayOrder []string
	var first, last time.Time
	for _, e := range r.Entries {
		s.ByStatus[strconv.Itoa(e.Status)]++
		if e.CDN != "" {
			s.CDNs[e.CDN]++
		}
		if e.ServerIsCF {
			s.CloudflareIPs++
		}
		s.TransferBytes += e.TransferSize
		hc := hosts[e.Host]
		if hc == nil {
			hc = &HostCount{Host: e.Host}
			hosts[e.Host] = hc
			hostOrder = append(hostOrder, e.Host)
		}
		hc.Requests++
		if hc.CDN == "" {
			hc.CDN = e.CDN
		}
		if e.ServerIsCF || e.CDN == "Cloudflare" {
			hc.Cloudflare = true
		}
		// 52x origin errors are listed on their own, not as blocks.
		blocked := e.Block != nil && e.Block.Blocked && !IsOriginError(e)
		if blocked {
			s.Blocked = append(s.Blocked, e.Index)
			hc.Blocked++
			if strings.Contains(strings.ToLower(e.Mitigated+" "+e.Block.Kind), "challenge") {
				s.Challenged++
			}
		}
		switch {
		case IsOriginError(e):
			s.OriginErrors = append(s.OriginErrors, e.Index)
			hc.Errors++
		case e.Status == 0 || e.Status >= 500:
			s.Errors = append(s.Errors, e.Index)
			hc.Errors++
		}
		if e.Slow {
			s.Slow = append(s.Slow, e.Index)
		}
		if e.RayID != "" {
			rr := rays[e.RayID]
			if rr == nil {
				rr = &RayRef{RayID: e.RayID, Colo: e.Colo}
				rays[e.RayID] = rr
				rayOrder = append(rayOrder, e.RayID)
			}
			rr.Entries = append(rr.Entries, e.Index)
		}
		if e.StartedAt != nil {
			if first.IsZero() || e.StartedAt.Before(first) {
				first = *e.StartedAt
			}
			end := e.StartedAt.Add(time.Duration(e.Timings.Total * float64(time.Millisecond)))
			if end.After(last) {
				last = end
			}
		}
	}
	for _, id := range rayOrder {
		s.Rays = append(s.Rays, *rays[id])
	}
	for _, h := range hostOrder {
		s.Hosts = append(s.Hosts, *hosts[h])
	}
	sort.SliceStable(s.Hosts, func(i, j int) bool { return s.Hosts[i].Requests > s.Hosts[j].Requests })
	if !first.IsZero() {
		r.StartedAt = &first
		r.DurationMs = float64(last.Sub(first).Microseconds()) / 1000
	}
	r.Summary = s
}

// IsOriginError reports a Cloudflare 52x / 530 origin error.
func IsOriginError(e Entry) bool {
	if e.Block != nil && e.Block.Kind == "Origin error" {
		return true
	}
	return e.Status >= 520 && e.Status <= 530 && (e.CDN == "Cloudflare" || e.RayID != "")
}

// PrimaryHost is the host with the most requests.
func (r *Result) PrimaryHost() string {
	if len(r.Summary.Hosts) == 0 {
		return ""
	}
	return r.Summary.Hosts[0].Host
}

// ByIndex returns the entry with the given 1-based index, or nil.
func (r *Result) ByIndex(i int) *Entry {
	if i < 1 || i > len(r.Entries) || r.Entries[i-1].Index != i {
		for k := range r.Entries {
			if r.Entries[k].Index == i {
				return &r.Entries[k]
			}
		}
		return nil
	}
	return &r.Entries[i-1]
}

// hopByHop headers are not replayed; the client sets them itself.
var hopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true, "transfer-encoding": true,
	"upgrade": true, "te": true, "trailer": true, "content-length": true,
}

// ReplaySpec turns an imported entry into a request for the Request view.
// Redacted headers and query parameters are left out (not sent as
// "REDACTED"), HTTP/2 pseudo-headers and connection headers are dropped, and
// the body is empty because request bodies are never imported.
func ReplaySpec(e Entry) probe.RequestSpec {
	spec := probe.RequestSpec{Name: fmt.Sprintf("HAR #%d", e.Index), Method: e.Method, URL: replayURL(e.URL)}
	switch v := strings.ToLower(e.HTTPVersion); {
	case strings.Contains(v, "/2") || v == "h2":
		spec.HTTPVersion = "2"
	case strings.Contains(v, "1.1"):
		spec.HTTPVersion = "1.1"
	default:
		spec.HTTPVersion = "auto"
	}
	host := e.Host
	for _, h := range e.RequestHeaders {
		n := strings.ToLower(strings.TrimSpace(h.Name))
		switch {
		case n == "" || strings.HasPrefix(n, ":") || hopByHop[n]:
			continue
		case IsRedacted(h.Value) && (SensitiveHeader(n) || n == "cookie"):
			continue
		case n == "host" && strings.EqualFold(stripPort(h.Value), host):
			continue
		case n == "referer" || n == "origin":
			h.Value = replayURL(h.Value)
		}
		spec.Headers = append(spec.Headers, probe.Header{Name: h.Name, Value: h.Value})
	}
	return spec
}

// replayURL drops redacted query parameters and redacted user-info.
func replayURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.User != nil {
		u.User = nil
	}
	if u.RawQuery != "" {
		var keep []string
		for _, p := range strings.Split(u.RawQuery, "&") {
			if _, v, _ := strings.Cut(p, "="); v == Redacted {
				continue
			}
			keep = append(keep, p)
		}
		u.RawQuery = strings.Join(keep, "&")
	}
	if strings.Contains(u.Fragment, Redacted) {
		u.Fragment, u.RawFragment = "", ""
	}
	return u.String()
}

func stripPort(h string) string {
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}
