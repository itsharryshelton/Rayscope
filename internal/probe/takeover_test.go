package probe

import (
	"context"
	"encoding/hex"
	"sync"
	"testing"
)

type fakeFetch struct {
	mu    sync.Mutex
	pages map[string]Hop // URL -> response
	urls  []string
}

func (f *fakeFetch) do(_ context.Context, spec RequestSpec) *RequestResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.urls = append(f.urls, spec.URL)
	if !spec.Insecure {
		panic("takeover GETs must not verify certificates (dangling hosts rarely have one)")
	}
	if h, ok := f.pages[spec.URL]; ok {
		return &RequestResult{Hops: []Hop{h}}
	}
	return &RequestResult{Error: "dial tcp: connection refused", Hops: []Hop{{Error: "connection refused"}}}
}

func TestTakeoverServiceFor(t *testing.T) {
	cases := map[string]string{
		"assets.s3.amazonaws.com":                            "AWS S3",
		"www.example.com.s3-website-us-east-1.amazonaws.com": "AWS S3",
		"bucket.s3.eu-west-2.amazonaws.com.":                 "AWS S3",
		"my-lb-123.eu-west-1.elb.amazonaws.com":              "",
		"d111111abcdef8.cloudfront.net":                      "AWS CloudFront",
		"contoso.azurewebsites.net":                          "Microsoft Azure",
		"contoso.trafficmanager.net":                         "Microsoft Azure",
		"acct.blob.core.windows.net":                         "Microsoft Azure",
		"user.github.io":                                     "GitHub Pages",
		"site.netlify.app":                                   "Netlify",
		"shop.myshopify.com":                                 "Shopify",
		"example.com.cdn.cloudflare.net":                     "",
		"github.io.example.com":                              "",
	}
	for target, want := range cases {
		got := ""
		if s := takeoverServiceFor(target); s != nil {
			got = s.Name
		}
		if got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
}

func TestCheckTakeover(t *testing.T) {
	world := fakeDNS{
		"1.1.1.1 assets.s3.amazonaws.com A +cd":     noerror(rrA("assets.s3.amazonaws.com", "52.216.1.1")...),
		"1.1.1.1 cdn.s3.amazonaws.com A +cd":        noerror(rrA("cdn.s3.amazonaws.com", "52.216.1.2")...),
		"1.1.1.1 old-app.azurewebsites.net A +cd":   {RCode: "NXDOMAIN"},
		"1.1.1.1 d1abc.cloudfront.net A +cd":        {RCode: "NXDOMAIN"},
		"1.1.1.1 acme.github.io A +cd":              noerror(rrA("acme.github.io", "185.199.108.153")...),
		"1.1.1.1 acme-api.herokudns.com A +cd":      noerror(rrA("acme-api.herokudns.com", "54.1.1.1")...),
		"1.1.1.1 gone.example-old-vendor.com A +cd": {RCode: "NXDOMAIN"},
		"1.1.1.1 broken.azurewebsites.net A +cd":    {RCode: "SERVFAIL"},
		"1.1.1.1 docs.example.com A +cd":            noerror(dnsRR{Name: "docs.example.com", Type: "CNAME", Data: "example-docs.netlify.app"}, rrA("example-docs.netlify.app", "75.2.60.5")[0]),
		"1.1.1.1 example-docs.netlify.app A +cd":    noerror(rrA("example-docs.netlify.app", "75.2.60.5")...),
		"1.1.1.1 plain.example.com A +cd":           noerror(rrA("plain.example.com", "192.0.2.10")...),
	}
	fetch := &fakeFetch{pages: map[string]Hop{
		"http://static.example.com/": {Status: 404, Body: "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"},
		"https://cdn.example.com/":   {Status: 200, Body: "<html>hello</html>"},
		"https://blog.example.com/":  {Status: 404, Body: "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"},
		"https://api.example.com/":   {Status: 200, Body: "{\"ok\":true}"},
		"https://docs.example.com/":  {Status: 404, Body: "Not Found - Request ID: 01ABC"},
	}}
	spec := TakeoverSpec{Records: []TakeoverRecord{
		{Zone: "example.com", Name: "static.example.com", Target: "assets.s3.amazonaws.com"},
		{Zone: "example.com", Name: "cdn.example.com", Target: "cdn.s3.amazonaws.com", Proxied: true},
		{Zone: "example.com", Name: "app.example.com", Target: "old-app.azurewebsites.net"},
		{Zone: "example.com", Name: "media.example.com", Target: "d1abc.cloudfront.net"},
		{Zone: "example.com", Name: "blog.example.com", Target: "acme.github.io"},
		{Zone: "example.com", Name: "api.example.com", Target: "acme-api.herokudns.com"},
		{Zone: "example.com", Name: "legacy.example.com", Target: "gone.example-old-vendor.com"},
		{Zone: "example.com", Name: "flaky.example.com", Target: "broken.azurewebsites.net"},
		{Name: "docs.example.com"}, // hostname mode: CNAME looked up
		{Name: "plain.example.com"},
		{Zone: "example.com", Name: "static.example.com", Target: "assets.s3.amazonaws.com"}, // duplicate: no second GET
	}}
	res := checkTakeover(context.Background(), spec, world.query, fetch.do)
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	byName := map[string][]TakeoverFinding{}
	for _, f := range res.Findings {
		byName[f.Name] = append(byName[f.Name], f)
	}
	want := map[string]struct{ status, level string }{
		"static.example.com": {"candidate", "bad"},
		"cdn.example.com":    {"live", "ok"},
		"app.example.com":    {"candidate", "bad"},
		"media.example.com":  {"dangling", "info"},
		"blog.example.com":   {"possible", "warn"},
		"api.example.com":    {"live", "ok"},
		"flaky.example.com":  {"error", "info"},
		"docs.example.com":   {"possible", "warn"},
		"plain.example.com":  {"no-cname", "ok"},
	}
	for name, w := range want {
		fs := byName[name]
		if len(fs) == 0 {
			t.Errorf("%s: no finding", name)
			continue
		}
		if fs[0].Status != w.status || fs[0].Level != w.level {
			t.Errorf("%s: %s/%s, want %s/%s (%s)", name, fs[0].Status, fs[0].Level, w.status, w.level, fs[0].Detail)
		}
	}
	if _, ok := byName["legacy.example.com"]; ok {
		t.Error("non-prone target should be skipped without All")
	}
	if s := byName["static.example.com"][0]; s.Fingerprint != "NoSuchBucket" || s.HTTPURL != "http://static.example.com/" || s.Service != "AWS S3" || s.Fix == "" {
		t.Errorf("S3 finding: %+v", s)
	}
	if s := byName["docs.example.com"][0]; s.Target != "example-docs.netlify.app" || s.Service != "Netlify" {
		t.Errorf("hostname mode: %+v", s)
	}
	// One GET per hostname; none for NXDOMAIN, fingerprint-less or non-prone targets.
	seen := map[string]int{}
	for _, u := range fetch.urls {
		seen[u]++
	}
	for u, n := range seen {
		if n > 1 {
			t.Errorf("%s fetched %d times", u, n)
		}
	}
	if len(fetch.urls) != 5 {
		t.Errorf("GETs: %v", fetch.urls)
	}
	if res.Findings[0].Level != "bad" {
		t.Errorf("findings not sorted by severity: %+v", res.Findings[0])
	}
	if len(byName["static.example.com"]) != 1 {
		t.Errorf("duplicate record not collapsed: %+v", byName["static.example.com"])
	}
	if res.Counts.Candidates != 2 || res.Counts.Possible != 2 || res.Counts.Dangling != 1 || res.Counts.Checked != 9 || res.Counts.Skipped != 1 || res.Counts.HTTPGets != 5 {
		t.Errorf("counts: %+v", res.Counts)
	}

	// All: every CNAME target is resolved (DNS only); NoHTTP: no GETs at all.
	fetch2 := &fakeFetch{}
	res = checkTakeover(context.Background(), TakeoverSpec{All: true, NoHTTP: true, Records: spec.Records[:7]}, world.query, fetch2.do)
	if len(fetch2.urls) != 0 {
		t.Errorf("NoHTTP made GETs: %v", fetch2.urls)
	}
	for _, f := range res.Findings {
		if f.Name == "legacy.example.com" && (f.Status != "dangling" || f.Level != "warn") {
			t.Errorf("unknown dangling target: %+v", f)
		}
		if f.Name == "static.example.com" && f.Status != "live" {
			t.Errorf("without HTTP the S3 record can only be live: %+v", f)
		}
	}
	if res.Counts.Skipped != 0 || res.Counts.Checked != 7 {
		t.Errorf("counts with All: %+v", res.Counts)
	}

	if r := checkTakeover(context.Background(), TakeoverSpec{}, world.query, nil); r.Error == "" {
		t.Error("empty spec accepted")
	}

	// A target on a platform whose DNS signs with compact denial answers
	// NOERROR + NSEC(NXNAME) rather than NXDOMAIN; that's still a dead target.
	nsec, _ := hex.DecodeString(compactNSEC)
	compact := fakeDNS{"1.1.1.1 old.azurewebsites.net A +cd": {RCode: "NOERROR",
		Authority: []dnsRR{{Name: "old.azurewebsites.net", Type: "NSEC", RData: nsec}}}}
	res = checkTakeover(context.Background(), TakeoverSpec{Records: []TakeoverRecord{{Name: "app.example.com", Target: "old.azurewebsites.net"}}}, compact.query, nil)
	if f := res.Findings[0]; f.Status != "candidate" || f.DNS != "NXDOMAIN (compact denial)" {
		t.Errorf("compact denial: %+v", f)
	}
}
