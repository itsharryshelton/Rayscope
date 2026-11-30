package view

import (
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

func hop(body string) probe.Hop {
	return probe.Hop{
		URL: "https://example.com/", Method: "GET", Status: 403, Proto: "HTTP/2.0", RemoteIP: "104.16.1.1", RemoteIsCF: true,
		RequestHeaders: []probe.Header{{Name: "User-Agent", Value: "curl/8"}},
		Headers:        []probe.Header{{Name: "server", Value: "cloudflare"}, {Name: "cf-ray", Value: "8f1a-LHR"}},
		Body:           body,
		Detect: probe.Detection{CDN: "Cloudflare", Stack: []string{"Cloudflare"}, RayID: "8f1a", Colo: "LHR", CacheStatus: "DYNAMIC",
			Block: &probe.BlockInfo{Blocked: true, Kind: "WAF block", Code: "1020", Source: "edge"},
			Flags: []probe.Flag{{Level: "bad", Text: "Blocked by WAF"}}},
		TLS: &probe.TLSSummary{Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", ServerName: "example.com", Verified: true,
			Chain: []probe.CertInfo{{CommonName: "example.com", IssuerOrg: "Google Trust Services", IssuerCN: "WE1",
				NotAfter: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), SANs: make([]string, 20), SANCount: 20}, {CommonName: "WE1"}}},
	}
}

func TestRequestOfBodyClipping(t *testing.T) {
	long := strings.Repeat("é", 2500) // multi-byte: clipping counts runes, not bytes
	cases := []struct {
		name      string
		bodyChars int
		body      string
		wantRunes int  // runes of the body before the marker
		clipped   bool // ends with the truncation marker
	}{
		{"default limit", 0, long, 2000, true},
		{"custom limit", 10, long, 10, true},
		{"no body", -1, long, 0, false},
		{"short body untouched", 0, "hello", 5, false},
		{"exact limit untouched", 5, "hello", 5, false},
	}
	for _, c := range cases {
		r := &probe.RequestResult{Hops: []probe.Hop{hop(c.body)}, Curl: "curl https://example.com/"}
		v := RequestOf("h1", r, Options{BodyChars: c.bodyChars})
		got := v.Hops[0].Body
		marked := strings.HasSuffix(got, "…[truncated]")
		got = strings.TrimSuffix(got, "…[truncated]")
		if n := len([]rune(got)); n != c.wantRunes || marked != c.clipped {
			t.Errorf("%s: %d runes, marker %v; want %d, %v", c.name, n, marked, c.wantRunes, c.clipped)
		}
		if v.HistoryID != "h1" || v.Curl == "" {
			t.Errorf("%s: id/curl not carried: %+v", c.name, v)
		}
	}
}

func TestHopOfShape(t *testing.T) {
	h := hop("x")
	v := HopOf(h, Options{})
	if v.ReqHeaders != nil {
		t.Error("request headers must be omitted unless asked for")
	}
	if v = HopOf(h, Options{RequestHeaders: true}); len(v.ReqHeaders) != 1 {
		t.Error("request headers missing")
	}
	if v.CDN != "Cloudflare" || v.RayID != "8f1a" || v.Colo != "LHR" || v.Block == nil || v.Block.Code != "1020" || len(v.Headers) != 2 {
		t.Errorf("detection not carried: %+v", v)
	}
	if len(v.Flags) != 1 || v.Flags[0] != "[bad] Blocked by WAF" {
		t.Errorf("flags = %v", v.Flags)
	}
	if v.TLS == nil || v.TLS.ChainLength != 2 || v.TLS.SNI != "example.com" || v.TLS.Leaf == nil {
		t.Fatalf("tls = %+v", v.TLS)
	}
	leaf := v.TLS.Leaf
	if len(leaf.SANs) != 15 || leaf.SANCount != 20 || leaf.NotAfter != "2027-01-02" || leaf.Issuer != "Google Trust Services / WE1" {
		t.Errorf("leaf = %+v", leaf)
	}
	if TLSOf(nil) != nil {
		t.Error("TLSOf(nil) must be nil")
	}
}

func TestCertOfIssuerFallback(t *testing.T) {
	if got := CertOf(probe.CertInfo{Issuer: "CN=Raw Issuer"}).Issuer; got != "CN=Raw Issuer" {
		t.Errorf("issuer fallback = %q", got)
	}
}

func TestMatrixOfDropsHeaders(t *testing.T) {
	r := &probe.MatrixResult{ByStatus: map[string]int{"403": 1, "200": 1}, Flags: []probe.Flag{{Level: "warn", Text: "curl blocked"}},
		Rows: []probe.MatrixRow{{Label: "curl", Status: 403, Headers: []probe.Header{{Name: "a", Value: "b"}}}, {Label: "chrome", Status: 200}}}
	v := MatrixOf("m1", r)
	if v.HistoryID != "m1" || len(v.Rows) != 2 || v.ByStatus["403"] != 1 || v.Flags[0] != "[warn] curl blocked" {
		t.Errorf("matrix = %+v", v)
	}
	for _, row := range v.Rows {
		if row.Headers != nil {
			t.Errorf("row %s keeps headers", row.Label)
		}
	}
	if r.Rows[0].Headers == nil {
		t.Error("MatrixOf must not modify the result")
	}
}

func TestCompareOfListsOnlyDiffs(t *testing.T) {
	long := strings.Repeat("a", 1000)
	r := &probe.CompareResult{LabelA: "Edge", LabelB: "Origin", BodySame: false,
		A: &probe.RequestResult{Hops: []probe.Hop{hop(long)}}, B: &probe.RequestResult{Hops: []probe.Hop{hop("b")}},
		Headers: []probe.HeaderDiff{
			{Name: "server", A: "cloudflare", B: "nginx", State: "diff"},
			{Name: "content-type", A: "text/html", B: "text/html", State: "same"},
			{Name: "cf-ray", A: "x", State: "a-only"},
			{Name: "vary", A: "y", B: "y", State: "same"},
		}}
	v := CompareOf("c1", r)
	if v.SameHeaders != 2 || len(v.HeaderDiffs) != 2 || v.HeaderDiffs[0].Name != "server" || v.HeaderDiffs[1].State != "a-only" {
		t.Errorf("diffs = %+v same=%d", v.HeaderDiffs, v.SameHeaders)
	}
	if v.A.Hops[0].Headers != nil || v.B.Hops[0].Headers != nil {
		t.Error("per-side header lists must be dropped (the diff covers them)")
	}
	if n := len([]rune(strings.TrimSuffix(v.A.Hops[0].Body, "…[truncated]"))); n != 600 {
		t.Errorf("compare bodies clip at 600, got %d", n)
	}
	if v.LabelA != "Edge" || v.HistoryID != "c1" {
		t.Errorf("labels/id = %+v", v)
	}
	if empty := CompareOf("", &probe.CompareResult{A: &probe.RequestResult{}, B: &probe.RequestResult{}}); empty.HeaderDiffs == nil {
		t.Error("headerDiffs must be [] not null")
	}
}

func TestSuiteRunOf(t *testing.T) {
	r := &suite.Run{SuiteID: "s", SuiteName: "S", Passed: 1, Failed: 1, Results: []suite.TestResult{
		{Name: "blocked", Status: 403, Checks: []suite.Check{{Desc: "status in [403]", Pass: true, Actual: "403"}},
			Result: &probe.RequestResult{Hops: []probe.Hop{hop("")}}},
		{Name: "error", Error: "dial tcp: refused"},
	}}
	v := SuiteRunOf("r1", r)
	if v.HistoryID != "r1" || v.Passed != 1 || v.Failed != 1 || len(v.Results) != 2 {
		t.Fatalf("run = %+v", v)
	}
	if b := v.Results[0].Block; b == nil || b.Code != "1020" {
		t.Errorf("block not lifted from the final hop: %+v", v.Results[0])
	}
	if v.Results[1].Block != nil || v.Results[1].Error == "" {
		t.Errorf("errored test = %+v", v.Results[1])
	}
}

func TestFlagTexts(t *testing.T) {
	if got := FlagTexts(nil); got == nil || len(got) != 0 {
		t.Errorf("FlagTexts(nil) = %#v, want empty non-nil", got)
	}
}
