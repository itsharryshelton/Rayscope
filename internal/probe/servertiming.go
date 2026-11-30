package probe

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ServerTimingEntry is one metric from a Server-Timing response header
// (W3C Server Timing: name *( ";" param ), params dur and desc).
type ServerTimingEntry struct {
	Name   string            `json:"name"`
	Dur    *float64          `json:"dur,omitempty"`    // milliseconds, as sent
	Desc   string            `json:"desc,omitempty"`   // unquoted
	Params map[string]string `json:"params,omitempty"` // any other params
}

// CFTiming summarises the Server-Timing metrics Cloudflare emits. Edge and
// origin come from cfEdge/cfOrigin (Rules, RUM) or edge/origin (the names in
// Cloudflare's changelog); edge excludes the origin fetch
// (cf.timings.edge_msec), Worker time is part of edge.
type CFTiming struct {
	EdgeMs      *float64 `json:"edgeMs,omitempty"`
	OriginMs    *float64 `json:"originMs,omitempty"`
	WorkerMs    *float64 `json:"workerMs,omitempty"`
	CacheStatus string   `json:"cacheStatus,omitempty"` // cfCacheStatus / cdn-cache desc
	L4          *CFL4    `json:"l4,omitempty"`
}

// CFL4 is Cloudflare's cfL4 metric: the client<->edge transport stats in the
// desc as a query string (?proto=TCP&rtt=…). rtt, min_rtt and rtt_var are
// Linux tcp_info values in microseconds (not documented by Cloudflare; the
// sample values and Workers' clientTcpRtt in ms agree), converted to ms here.
type CFL4 struct {
	Proto        string   `json:"proto,omitempty"`
	RTTMs        *float64 `json:"rttMs,omitempty"`
	MinRTTMs     *float64 `json:"minRttMs,omitempty"`
	RTTVarMs     *float64 `json:"rttVarMs,omitempty"`
	Sent         *int64   `json:"sent,omitempty"` // packets
	Recv         *int64   `json:"recv,omitempty"`
	Lost         *int64   `json:"lost,omitempty"`
	Retrans      *int64   `json:"retrans,omitempty"`
	SentBytes    *int64   `json:"sentBytes,omitempty"`
	RecvBytes    *int64   `json:"recvBytes,omitempty"`
	DeliveryRate *int64   `json:"deliveryRate,omitempty"` // bytes/s
	Cwnd         *int64   `json:"cwnd,omitempty"`         // packets
	UnsentBytes  *int64   `json:"unsentBytes,omitempty"`
	Raw          string   `json:"raw"`
}

// ParseServerTiming parses every Server-Timing header value (each a comma
// list) per the W3C grammar: tokens, OWS around ";" and "=", quoted-string
// values with backslash escapes. For a repeated param the first one wins.
// Malformed metrics are skipped, never fatal.
func ParseServerTiming(values []string) []ServerTimingEntry {
	var out []ServerTimingEntry
	for _, v := range values {
		out = append(out, parseServerTimingValue(v)...)
	}
	return out
}

func isTokenChar(c byte) bool {
	if c <= ' ' || c >= 0x7f {
		return false
	}
	return !strings.ContainsRune(`()<>@,;:\"/[]?={}`, rune(c))
}

func parseServerTimingValue(s string) []ServerTimingEntry {
	var out []ServerTimingEntry
	i := 0
	ows := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	token := func() string {
		st := i
		for i < len(s) && isTokenChar(s[i]) {
			i++
		}
		return s[st:i]
	}
	// skipToComma moves past the next top-level comma (quoted strings respected).
	skipToComma := func() {
		for i < len(s) {
			switch s[i] {
			case '"':
				_ = quoted(s, &i)
				continue
			case ',':
				i++
				return
			}
			i++
		}
	}
	for i < len(s) {
		ows()
		if i < len(s) && s[i] == ',' {
			i++
			continue
		}
		name := token()
		if name == "" {
			skipToComma()
			continue
		}
		e := ServerTimingEntry{Name: name}
		seen := map[string]bool{}
	params:
		for {
			ows()
			if i >= len(s) {
				break
			}
			switch s[i] {
			case ',':
				i++
				break params
			case ';':
				i++
				ows()
				pn := strings.ToLower(token())
				ows()
				val := ""
				if i < len(s) && s[i] == '=' {
					i++
					ows()
					if i < len(s) && s[i] == '"' {
						val = quoted(s, &i)
					} else {
						// Lenient: up to the next delimiter, so an unquoted
						// desc=?proto=TCP&rtt=… (not a strict token) survives.
						st := i
						for i < len(s) && !strings.ContainsRune(";, \t", rune(s[i])) {
							i++
						}
						val = s[st:i]
					}
				}
				if pn == "" || seen[pn] {
					continue
				}
				seen[pn] = true
				switch pn {
				case "dur":
					if f, err := strconv.ParseFloat(val, 64); err == nil {
						e.Dur = &f
					}
				case "desc":
					e.Desc = val
				default:
					if e.Params == nil {
						e.Params = map[string]string{}
					}
					e.Params[pn] = val
				}
			default:
				skipToComma() // junk after the metric; drop it but keep the metric
				break params
			}
		}
		out = append(out, e)
	}
	return out
}

// quoted reads a quoted-string starting at s[*i] == '"' and returns its
// unescaped content, leaving *i after the closing quote (or at the end).
func quoted(s string, i *int) string {
	var b strings.Builder
	j := *i + 1
	for j < len(s) {
		c := s[j]
		if c == '\\' && j+1 < len(s) {
			b.WriteByte(s[j+1])
			j += 2
			continue
		}
		if c == '"' {
			j++
			break
		}
		b.WriteByte(c)
		j++
	}
	*i = j
	return b.String()
}

// CloudflareTiming extracts Cloudflare's metrics. cf-prefixed names
// (cfEdge, cfOrigin, cfWorker, cfCacheStatus, cfL4) always count; the bare
// edge / origin / cdn-cache names only when the response came through
// Cloudflare (other CDNs may use them too). Returns nil when none is present.
func CloudflareTiming(entries []ServerTimingEntry, viaCloudflare bool) *CFTiming {
	var t CFTiming
	found := false
	for _, e := range entries {
		n := strings.ToLower(e.Name)
		switch {
		case n == "cfedge" || viaCloudflare && n == "edge":
			if e.Dur != nil && t.EdgeMs == nil {
				t.EdgeMs, found = e.Dur, true
			}
		case n == "cforigin" || viaCloudflare && n == "origin":
			if e.Dur != nil && t.OriginMs == nil {
				t.OriginMs, found = e.Dur, true
			}
		case n == "cfworker":
			if e.Dur != nil && t.WorkerMs == nil {
				t.WorkerMs, found = e.Dur, true
			}
		case n == "cfcachestatus" || viaCloudflare && n == "cdn-cache":
			if e.Desc != "" && t.CacheStatus == "" {
				t.CacheStatus, found = e.Desc, true
			}
		case n == "cfl4":
			if t.L4 == nil {
				t.L4, found = parseCFL4(e.Desc), true
			}
		}
	}
	if !found {
		return nil
	}
	return &t
}

func parseCFL4(desc string) *CFL4 {
	l := &CFL4{Raw: desc}
	q, _ := url.ParseQuery(strings.TrimPrefix(strings.TrimSpace(desc), "?"))
	usToMs := func(k string) *float64 {
		f, err := strconv.ParseFloat(q.Get(k), 64)
		if err != nil {
			return nil
		}
		f /= 1000
		return &f
	}
	num := func(k string) *int64 {
		n, err := strconv.ParseInt(q.Get(k), 10, 64)
		if err != nil {
			return nil
		}
		return &n
	}
	l.Proto = q.Get("proto")
	l.RTTMs, l.MinRTTMs, l.RTTVarMs = usToMs("rtt"), usToMs("min_rtt"), usToMs("rtt_var")
	l.Sent, l.Recv, l.Lost, l.Retrans = num("sent"), num("recv"), num("lost"), num("retrans")
	l.SentBytes, l.RecvBytes = num("sent_bytes"), num("recv_bytes")
	l.DeliveryRate, l.Cwnd, l.UnsentBytes = num("delivery_rate"), num("cwnd"), num("unsent_bytes")
	return l
}

// fmtDurMs renders a millisecond value: whole numbers as sent, otherwise one
// decimal below 10 ms and rounded above.
func fmtDurMs(v float64) string {
	if v < 10 && v != float64(int64(v)) {
		return strconv.FormatFloat(v, 'f', 1, 64) + " ms"
	}
	return strconv.FormatFloat(v, 'f', 0, 64) + " ms"
}

// Summary is the one-line flag text, e.g.
// "Origin 150 ms · edge 12 ms · Worker 7 ms · client RTT 13.8 ms".
func (t *CFTiming) Summary() string {
	if t == nil {
		return ""
	}
	var parts []string
	if t.OriginMs != nil {
		parts = append(parts, "origin "+fmtDurMs(*t.OriginMs))
	}
	if t.EdgeMs != nil {
		parts = append(parts, "edge "+fmtDurMs(*t.EdgeMs))
	}
	if t.WorkerMs != nil {
		parts = append(parts, "Worker "+fmtDurMs(*t.WorkerMs))
	}
	if t.L4 != nil && t.L4.RTTMs != nil {
		parts = append(parts, fmt.Sprintf("client RTT %.1f ms", *t.L4.RTTMs))
	}
	if len(parts) == 0 {
		return ""
	}
	s := strings.Join(parts, " · ")
	return strings.ToUpper(s[:1]) + s[1:]
}

// timingFlags are the request-view chips for Cloudflare Server-Timing.
func timingFlags(t *CFTiming) []Flag {
	if t == nil {
		return nil
	}
	var f []Flag
	if s := t.Summary(); s != "" {
		lvl := "info"
		if t.OriginMs != nil && *t.OriginMs >= 1000 {
			lvl = "warn"
		}
		f = append(f, Flag{Level: lvl, Text: s})
	}
	if l := t.L4; l != nil {
		var lost, re int64
		if l.Lost != nil {
			lost = *l.Lost
		}
		if l.Retrans != nil {
			re = *l.Retrans
		}
		if lost > 0 || re > 0 {
			f = append(f, Flag{Level: "warn", Text: fmt.Sprintf("Client %s: %d lost, %d retransmitted packets", firstNonEmpty(l.Proto, "connection"), lost, re)})
		}
	}
	return f
}
