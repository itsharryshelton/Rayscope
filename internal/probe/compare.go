package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// CompareSpec runs two requests side by side.
type CompareSpec struct {
	LabelA string      `json:"labelA,omitempty"`
	LabelB string      `json:"labelB,omitempty"`
	A      RequestSpec `json:"a"`
	B      RequestSpec `json:"b"`
}

// HeaderDiff is one row of the header comparison.
type HeaderDiff struct {
	Name  string `json:"name"`
	A     string `json:"a"`
	B     string `json:"b"`
	State string `json:"state"` // same | diff | a-only | b-only
	// Volatile headers differ on every request (ray ids, cookies, dates),
	// so a difference there is expected noise.
	Volatile bool `json:"volatile,omitempty"`
}

var volatileHeaders = map[string]bool{
	"cf-ray": true, "date": true, "set-cookie": true, "report-to": true, "nel": true, "age": true,
	"x-amz-cf-id": true, "expires": true, "x-request-id": true, "server-timing": true, "x-vercel-id": true,
	"x-served-by": false, "x-fastly-request-id": true, "x-nf-request-id": true, "x-azure-ref": true,
	"akamai-grn": true, "x-iinfo": true, "x-amzn-requestid": true, "x-amzn-trace-id": true, "x-amz-request-id": true,
	"x-amz-id-2": true, "cf-chl-gen": true, "x-cache-hits": true, "x-timer": true, "last-modified": false,
}

// CompareResult is the side-by-side outcome.
type CompareResult struct {
	Spec      CompareSpec    `json:"spec"`
	StartedAt time.Time      `json:"startedAt"`
	LabelA    string         `json:"labelA"`
	LabelB    string         `json:"labelB"`
	A         *RequestResult `json:"a"`
	B         *RequestResult `json:"b"`
	Headers   []HeaderDiff   `json:"headers"`
	BodySame  bool           `json:"bodySame"`
	Flags     []Flag         `json:"flags,omitempty"`
}

// EdgeVsOrigin builds a CompareSpec that sends the same request normally
// (through DNS, i.e. the edge) and pinned to originIP.
func EdgeVsOrigin(base RequestSpec, originIP string, originInsecure bool) CompareSpec {
	a := base
	a.ResolveIP = ""
	b := base
	b.ResolveIP = originIP
	b.Insecure = base.Insecure || originInsecure
	return CompareSpec{LabelA: "Edge (DNS)", LabelB: "Origin " + originIP, A: a, B: b}
}

// Compare runs both requests concurrently and diffs the final hops.
func Compare(ctx context.Context, spec CompareSpec) *CompareResult {
	res := &CompareResult{Spec: spec, StartedAt: time.Now(), LabelA: firstNonEmpty(spec.LabelA, "A"), LabelB: firstNonEmpty(spec.LabelB, "B")}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); res.A = Do(ctx, spec.A) }()
	go func() { defer wg.Done(); res.B = Do(ctx, spec.B) }()
	wg.Wait()

	ha, hb := res.A.Final(), res.B.Final()
	if ha == nil || hb == nil {
		return res
	}
	am, bm := headerMap(ha.Headers), headerMap(hb.Headers)
	names := map[string]bool{}
	for k := range am {
		names[k] = true
	}
	for k := range bm {
		names[k] = true
	}
	var keys []string
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, aok := am[k]
		b, bok := bm[k]
		d := HeaderDiff{Name: k, A: a, B: b, Volatile: volatileHeaders[k]}
		switch {
		case aok && !bok:
			d.State = "a-only"
		case bok && !aok:
			d.State = "b-only"
		case a == b:
			d.State = "same"
		default:
			d.State = "diff"
		}
		res.Headers = append(res.Headers, d)
	}
	res.BodySame = bodyHash(ha.Body) == bodyHash(hb.Body) && ha.BodyBytes == hb.BodyBytes

	add := func(l, f string, a ...any) { res.Flags = append(res.Flags, Flag{l, fmt.Sprintf(f, a...)}) }
	if ha.Status == hb.Status {
		add("ok", "Both returned %d", ha.Status)
	} else {
		add("warn", "%s returned %d, %s returned %d", res.LabelA, ha.Status, res.LabelB, hb.Status)
	}
	if res.BodySame {
		add("ok", "Bodies identical (%d bytes)", ha.BodyBytes)
	} else {
		add("info", "Bodies differ (%d vs %d bytes)", ha.BodyBytes, hb.BodyBytes)
	}
	if ha.Detect.CDN != hb.Detect.CDN {
		add("info", "CDN: %s vs %s", orDash(ha.Detect.CDN), orDash(hb.Detect.CDN))
	}
	if ha.RemoteIP != "" && hb.RemoteIP != "" {
		add("info", "Connected to %s vs %s", ha.RemoteIP, hb.RemoteIP)
	}
	if ha.TLS != nil && hb.TLS != nil && len(ha.TLS.Chain) > 0 && len(hb.TLS.Chain) > 0 {
		if ha.TLS.Chain[0].SHA256 != hb.TLS.Chain[0].SHA256 {
			add("info", "Different certificates: %s vs %s", ha.TLS.Chain[0].IssuerCN, hb.TLS.Chain[0].IssuerCN)
		}
	}
	return res
}

func headerMap(h []Header) map[string]string {
	m := map[string]string{}
	for _, x := range h {
		k := strings.ToLower(x.Name)
		if v, ok := m[k]; ok {
			m[k] = v + "\n" + x.Value
		} else {
			m[k] = x.Value
		}
	}
	return m
}

func bodyHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
