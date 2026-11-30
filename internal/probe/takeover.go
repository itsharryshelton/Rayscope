package probe

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Dangling CNAME / subdomain-takeover candidates. A CNAME to a hosting
// platform outlives the resource it named: when the bucket, app or site is
// deleted, whoever creates a resource with the same name on that platform
// serves content on the customer's hostname. The check resolves each CNAME
// target (DNS only) and, for live targets on platforms with a known "nothing
// here" page, sends at most one HTTP GET per hostname to match it.

// TakeoverService is a hosting platform whose dangling CNAMEs matter.
type TakeoverService struct {
	Name     string   `json:"name"`
	Suffixes []string `json:"suffixes"`
	// Claim is how re-claiming works on the platform: "vulnerable" (anyone can
	// create a resource with the dangling name), "edge" (only in some cases or
	// with extra steps) or "safe" (the platform blocks it; still remove the
	// record).
	Claim        string   `json:"claim"`
	Fingerprints []string `json:"fingerprints,omitempty"` // body text of the "no such resource" page
	PlainHTTP    bool     `json:"plainHttp,omitempty"`    // fetch over http:// (e.g. S3 website endpoints)
	match        func(string) bool
}

// TakeoverServices is the documented list of takeover-prone CNAME targets.
// Claim status and fingerprints follow can-i-take-over-xyz
// (https://github.com/EdOverflow/can-i-take-over-xyz, checked November 2026);
// Azure suffixes follow its Azure entry. Keep fingerprints specific: they are
// only matched for targets on the service's own suffixes.
var TakeoverServices = []TakeoverService{
	{Name: "AWS S3", Suffixes: []string{".s3.amazonaws.com", ".s3-website*.amazonaws.com", ".s3.<region>.amazonaws.com"}, Claim: "vulnerable",
		Fingerprints: []string{"NoSuchBucket", "The specified bucket does not exist"}, PlainHTTP: true,
		match: func(t string) bool {
			return strings.HasSuffix(t, ".amazonaws.com") && (strings.Contains(t, ".s3.") || strings.Contains(t, ".s3-"))
		}},
	{Name: "AWS Elastic Beanstalk", Suffixes: []string{".elasticbeanstalk.com"}, Claim: "vulnerable"},
	{Name: "AWS CloudFront", Suffixes: []string{".cloudfront.net"}, Claim: "safe"},
	{Name: "Microsoft Azure", Suffixes: []string{".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net",
		".blob.core.windows.net", ".azureedge.net", ".azure-api.net", ".azurecontainer.io", ".azurehdinsight.net", ".azurecr.io",
		".database.windows.net", ".azuredatalakestore.net", ".search.windows.net", ".redis.cache.windows.net", ".servicebus.windows.net",
		".visualstudio.com"}, Claim: "vulnerable"},
	{Name: "Heroku", Suffixes: []string{".herokuapp.com", ".herokudns.com"}, Claim: "edge", Fingerprints: []string{"No such app", "There's nothing here, yet."}},
	{Name: "GitHub Pages", Suffixes: []string{".github.io"}, Claim: "edge", Fingerprints: []string{"There isn't a GitHub Pages site here."}},
	{Name: "Netlify", Suffixes: []string{".netlify.app", ".netlify.com"}, Claim: "edge", Fingerprints: []string{"Not Found - Request ID:"}},
	{Name: "Fastly", Suffixes: []string{".fastly.net", ".fastlylb.net"}, Claim: "safe", Fingerprints: []string{"Fastly error: unknown domain"}},
	{Name: "Pantheon", Suffixes: []string{".pantheonsite.io"}, Claim: "vulnerable", Fingerprints: []string{"404 error unknown site!", "The gods are wise, but do not know of the site which you seek"}},
	{Name: "Shopify", Suffixes: []string{".myshopify.com"}, Claim: "edge", Fingerprints: []string{"Sorry, this shop is currently unavailable."}},
	{Name: "Zendesk", Suffixes: []string{".zendesk.com"}, Claim: "safe", Fingerprints: []string{"Help Center Closed"}},
	{Name: "Ghost", Suffixes: []string{".ghost.io"}, Claim: "vulnerable", Fingerprints: []string{"Failed to resolve DNS path for this host", "Site unavailable"}},
	{Name: "Read the Docs", Suffixes: []string{".readthedocs.io"}, Claim: "vulnerable", Fingerprints: []string{"The link you have followed or the URL that you entered does not exist.", "unknown to Read the Docs"}},
	{Name: "Bitbucket", Suffixes: []string{".bitbucket.io"}, Claim: "vulnerable", Fingerprints: []string{"Repository not found"}},
	{Name: "WP Engine", Suffixes: []string{".wpengine.com", ".wpenginepowered.com"}, Claim: "safe"},
	{Name: "WordPress.com", Suffixes: []string{".wordpress.com"}, Claim: "vulnerable", Fingerprints: []string{"Do you want to register"}},
	{Name: "Surge.sh", Suffixes: []string{".surge.sh"}, Claim: "vulnerable", Fingerprints: []string{"project not found"}},
	{Name: "Tumblr", Suffixes: []string{".tumblr.com"}, Claim: "edge", Fingerprints: []string{"Whatever you were looking for doesn't currently exist at this address"}},
	{Name: "Webflow", Suffixes: []string{".webflow.com", ".webflow.io"}, Claim: "edge", Fingerprints: []string{"The page you are looking for doesn't exist or has been moved."}},
	{Name: "Help Scout", Suffixes: []string{".helpscoutdocs.com"}, Claim: "vulnerable", Fingerprints: []string{"No settings were found for this company:"}},
	{Name: "Agile CRM", Suffixes: []string{".agilecrm.com"}, Claim: "vulnerable", Fingerprints: []string{"Sorry, this page is no longer available."}},
	{Name: "ngrok", Suffixes: []string{".ngrok.io"}, Claim: "vulnerable", Fingerprints: []string{".ngrok.io not found"}},
	{Name: "Strikingly", Suffixes: []string{".strikinglydns.com"}, Claim: "vulnerable", Fingerprints: []string{"PAGE NOT FOUND."}},
	{Name: "Gemfury", Suffixes: []string{".furyns.com"}, Claim: "vulnerable", Fingerprints: []string{"404: This page could not be found."}},
	{Name: "Canny", Suffixes: []string{".canny.io"}, Claim: "vulnerable", Fingerprints: []string{"Company Not Found", "There is no such company. Did you enter the right URL?"}},
	{Name: "Pingdom", Suffixes: []string{".pingdom.com"}, Claim: "vulnerable", Fingerprints: []string{"Sorry, couldn't find the status page"}},
	{Name: "Vercel", Suffixes: []string{".vercel-dns.com", ".vercel.app"}, Claim: "edge", Fingerprints: []string{"DEPLOYMENT_NOT_FOUND"}},
	{Name: "Unbounce", Suffixes: []string{".unbouncepages.com"}, Claim: "safe", Fingerprints: []string{"The requested URL was not found on this server."}},
	{Name: "Kinsta", Suffixes: []string{".kinsta.cloud"}, Claim: "safe", Fingerprints: []string{"No Site For Domain"}},
	{Name: "UserVoice", Suffixes: []string{".uservoice.com"}, Claim: "safe", Fingerprints: []string{"This UserVoice subdomain is currently available!"}},
}

func (s *TakeoverService) matches(target string) bool {
	if s.match != nil {
		return s.match(target)
	}
	for _, suf := range s.Suffixes {
		if strings.HasSuffix(target, suf) {
			return true
		}
	}
	return false
}

// takeoverServiceFor returns the platform a CNAME target belongs to.
func takeoverServiceFor(target string) *TakeoverService {
	target = fqdn(target)
	for i := range TakeoverServices {
		if TakeoverServices[i].matches(target) {
			return &TakeoverServices[i]
		}
	}
	return nil
}

// TakeoverRecord is one CNAME to check.
type TakeoverRecord struct {
	Zone    string `json:"zone,omitempty"`
	Name    string `json:"name"`
	Target  string `json:"target,omitempty" jsonschema:"CNAME target; looked up when empty"`
	Proxied bool   `json:"proxied,omitempty"`
}

// TakeoverSpec says what to check.
type TakeoverSpec struct {
	Records   []TakeoverRecord `json:"records,omitempty"`
	All       bool             `json:"all,omitempty"`    // resolve every CNAME target, not just takeover-prone platforms (DNS only)
	NoHTTP    bool             `json:"noHttp,omitempty"` // DNS only: no GET to live candidates
	TimeoutMs int              `json:"timeoutMs,omitempty"`
}

// TakeoverFinding is the outcome for one CNAME.
type TakeoverFinding struct {
	Zone        string   `json:"zone,omitempty"`
	Name        string   `json:"name"`
	Target      string   `json:"target"`
	Chain       []string `json:"chain,omitempty"`
	Proxied     bool     `json:"proxied,omitempty"`
	Service     string   `json:"service,omitempty"`
	Claim       string   `json:"claim,omitempty"`
	Status      string   `json:"status"` // candidate | possible | dangling | live | no-address | error | no-cname
	Level       string   `json:"level"`  // bad | warn | info | ok
	DNS         string   `json:"dns,omitempty"`
	TargetIPs   []string `json:"targetIps,omitempty"`
	HTTPURL     string   `json:"httpUrl,omitempty"`
	HTTPStatus  int      `json:"httpStatus,omitempty"`
	HTTPError   string   `json:"httpError,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Detail      string   `json:"detail"`
	Fix         string   `json:"fix,omitempty"`
}

// TakeoverCounts tallies findings by status.
type TakeoverCounts struct {
	Checked    int `json:"checked"`
	Candidates int `json:"candidates"`
	Possible   int `json:"possible"`
	Dangling   int `json:"dangling"`
	Live       int `json:"live"`
	Other      int `json:"other"`
	Skipped    int `json:"skipped"` // CNAMEs to platforms not on the list (without All)
	HTTPGets   int `json:"httpGets"`
}

// TakeoverResult is the outcome of a takeover check.
type TakeoverResult struct {
	Spec       TakeoverSpec      `json:"spec"`
	StartedAt  time.Time         `json:"startedAt"`
	DurationMs float64           `json:"durationMs"`
	Findings   []TakeoverFinding `json:"findings"`
	Counts     TakeoverCounts    `json:"counts"`
	Flags      []Flag            `json:"flags,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// maxTakeoverRecords bounds one run.
const maxTakeoverRecords = 2000

// Fetcher performs one HTTP request (probe.Do, or a fake in tests).
type Fetcher func(ctx context.Context, spec RequestSpec) *RequestResult

// CheckTakeover resolves each record's CNAME target and classifies it.
func CheckTakeover(ctx context.Context, spec TakeoverSpec, fetch Fetcher) *TakeoverResult {
	return checkTakeover(ctx, spec, wireQuery, fetch)
}

func checkTakeover(ctx context.Context, spec TakeoverSpec, q queryFunc, fetch Fetcher) *TakeoverResult {
	t0 := time.Now()
	res := &TakeoverResult{Spec: spec, StartedAt: t0, Findings: []TakeoverFinding{}}
	if spec.TimeoutMs <= 0 {
		spec.TimeoutMs = 120000
	}
	seen := map[string]bool{}
	var recs []TakeoverRecord
	for _, r := range spec.Records {
		if k := fqdn(r.Name) + "|" + fqdn(r.Target); r.Name != "" && !seen[k] {
			seen[k] = true
			recs = append(recs, r)
		}
	}
	spec.Records = recs
	if len(spec.Records) == 0 {
		res.Error = "no CNAME records or hostnames to check"
		return res
	}
	if len(spec.Records) > maxTakeoverRecords {
		res.Error = fmt.Sprintf("%d records; at most %d per run (filter by zone)", len(spec.Records), maxTakeoverRecords)
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutMs)*time.Millisecond)
	defer cancel()
	c := newDNSChecker(q)

	out := make([]*TakeoverFinding, len(spec.Records))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	fetched := map[string]bool{} // one GET per hostname
	for i, rec := range spec.Records {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = c.takeoverOne(ctx, rec, spec, fetch, func(host string) bool {
				mu.Lock()
				defer mu.Unlock()
				if fetched[host] {
					return false
				}
				fetched[host] = true
				return true
			})
		}()
	}
	wg.Wait()
	for _, f := range out {
		if f == nil {
			res.Counts.Skipped++
			continue
		}
		res.Counts.Checked++
		switch f.Status {
		case "candidate":
			res.Counts.Candidates++
		case "possible":
			res.Counts.Possible++
		case "dangling":
			res.Counts.Dangling++
		case "live":
			res.Counts.Live++
		default:
			res.Counts.Other++
		}
		if f.HTTPURL != "" {
			res.Counts.HTTPGets++
		}
		res.Findings = append(res.Findings, *f)
	}
	sort.SliceStable(res.Findings, func(a, b int) bool {
		fa, fb := res.Findings[a], res.Findings[b]
		if levelRank(fa.Level) != levelRank(fb.Level) {
			return levelRank(fa.Level) > levelRank(fb.Level)
		}
		return fa.Name < fb.Name
	})
	res.Flags = takeoverFlags(res.Counts)
	res.DurationMs = float64(time.Since(t0).Microseconds()) / 1000
	return res
}

// takeoverOne checks one record; nil means skipped (not a takeover-prone
// target and All is off).
func (c *dnsChecker) takeoverOne(ctx context.Context, rec TakeoverRecord, spec TakeoverSpec, fetch Fetcher, claimGET func(string) bool) *TakeoverFinding {
	f := &TakeoverFinding{Zone: rec.Zone, Name: fqdn(rec.Name), Target: fqdn(rec.Target), Proxied: rec.Proxied}
	if f.Target == "" { // hostname mode: find its CNAME
		r, err := c.recurse(ctx, f.Name, "A", true)
		if err != nil {
			f.Status, f.Level, f.Detail = "error", "info", "lookup failed: "+err.Error()
			return f
		}
		chain := cnameChain(f.Name, r.Answer)
		if len(chain) == 0 {
			f.Status, f.Level, f.DNS = "no-cname", "ok", r.RCode
			f.Detail = "No CNAME at this name (" + r.RCode + ")."
			return f
		}
		f.Target = chain[0]
		for _, t := range chain { // prefer the hop that's on a takeover-prone platform
			if takeoverServiceFor(t) != nil {
				f.Target = t
				break
			}
		}
	}
	svc := takeoverServiceFor(f.Target)
	if svc == nil && !spec.All {
		return nil
	}
	if svc != nil {
		f.Service, f.Claim = svc.Name, svc.Claim
	}
	r, err := c.recurse(ctx, f.Target, "A", true)
	if err != nil {
		f.Status, f.Level, f.Detail = "error", "info", "resolving the target failed: "+err.Error()
		return f
	}
	f.DNS = r.RCode
	f.Chain = cnameChain(f.Target, r.Answer)
	for _, rr := range r.Answer {
		if rr.Type == "A" {
			f.TargetIPs = append(f.TargetIPs, rr.Data)
		}
	}
	final := f.Target
	if len(f.Chain) > 0 {
		final = f.Chain[len(f.Chain)-1]
	}
	switch {
	case len(f.TargetIPs) == 0 && r.denies(final):
		if r.RCode != "NXDOMAIN" {
			f.DNS = "NXDOMAIN (compact denial)"
		}
		why := "the target doesn't exist (NXDOMAIN)"
		if final != f.Target {
			why = "the target's CNAME chain ends at " + final + ", which doesn't exist (NXDOMAIN)"
		}
		classifyDangling(f, svc, why)
		return f
	case r.RCode != "NOERROR":
		f.Status, f.Level = "error", "info"
		f.Detail = "The target answered " + r.RCode + "; can't tell whether it exists."
		return f
	case len(f.TargetIPs) == 0:
		f.Status, f.Level = "no-address", "info"
		f.Detail = "The target exists but has no A record (NODATA)."
		return f
	}
	f.Status, f.Level = "live", "ok"
	f.Detail = "The target resolves (" + strings.Join(f.TargetIPs, ", ") + ")."
	if svc == nil || len(svc.Fingerprints) == 0 || spec.NoHTTP || fetch == nil || !claimGET(f.Name) {
		return f
	}
	scheme := "https"
	if svc.PlainHTTP && !f.Proxied {
		scheme = "http"
	}
	f.HTTPURL = scheme + "://" + f.Name + "/"
	hr := fetch(ctx, RequestSpec{URL: f.HTTPURL, Method: "GET", Insecure: true, TimeoutMs: 10000, MaxBodyBytes: 256 << 10})
	hop := hr.Final()
	if hop == nil || hop.Status == 0 {
		f.HTTPError = firstNonEmpty(hr.Error, "no response")
		f.Detail += " One GET to " + f.HTTPURL + " got no HTTP response, so the page couldn't be fingerprinted."
		return f
	}
	f.HTTPStatus = hop.Status
	body := strings.ToLower(hop.Body)
	for _, fp := range svc.Fingerprints {
		if strings.Contains(body, strings.ToLower(fp)) {
			f.Fingerprint = fp
			classifyDangling(f, svc, fmt.Sprintf("%s answers %s with %q (HTTP %d) — the resource it names no longer exists", svc.Name, f.HTTPURL, fp, hop.Status))
			return f
		}
	}
	f.Detail += fmt.Sprintf(" GET %s: HTTP %d, no %s \"not found\" fingerprint.", f.HTTPURL, hop.Status, svc.Name)
	return f
}

// classifyDangling sets status, level, detail and fix for a dead target.
func classifyDangling(f *TakeoverFinding, svc *TakeoverService, why string) {
	proxied := ""
	if f.Proxied {
		proxied = " The record is proxied, so the hijacker's content would be served through Cloudflare on this hostname."
	}
	fix := "Delete the CNAME for " + f.Name + " (or point it at a resource you control). If the resource should exist, recreate it on " + firstNonEmpty(f.Service, "the platform") + " first."
	switch {
	case svc == nil:
		f.Status, f.Level = "dangling", "warn"
		f.Detail = "Dangling CNAME: " + why + ". Whoever can create that name — its zone's owner, or anyone who registers the domain if it lapses — controls " + f.Name + "." + proxied
		fix = "Delete the CNAME for " + f.Name + ", or recreate the target if it should exist."
	case svc.Claim == "vulnerable":
		f.Status, f.Level = "candidate", "bad"
		f.Detail = "Takeover candidate: " + why + ". Anyone can create a resource with that name on " + svc.Name + " and serve content on " + f.Name + "." + proxied
	case svc.Claim == "edge":
		f.Status, f.Level = "possible", "warn"
		f.Detail = "Possible takeover: " + why + ". " + svc.Name + " allows re-claiming only in some cases (e.g. without domain verification)." + proxied
	default:
		f.Status, f.Level = "dangling", "info"
		f.Detail = "Dangling CNAME: " + why + ". " + svc.Name + " blocks other customers from claiming the name, but the record is stale."
	}
	f.Fix = fix
}

func takeoverFlags(c TakeoverCounts) []Flag {
	var fl []Flag
	if c.Candidates > 0 {
		fl = append(fl, Flag{"bad", fmt.Sprintf("%d takeover candidate(s)", c.Candidates)})
	}
	if c.Possible > 0 {
		fl = append(fl, Flag{"warn", fmt.Sprintf("%d possible takeover(s)", c.Possible)})
	}
	if c.Dangling > 0 {
		fl = append(fl, Flag{"warn", fmt.Sprintf("%d dangling CNAME(s)", c.Dangling)})
	}
	if c.Checked > 0 && c.Candidates+c.Possible+c.Dangling == 0 {
		fl = append(fl, Flag{"ok", "No dangling CNAMEs found"})
	}
	if c.Skipped > 0 {
		fl = append(fl, Flag{"info", fmt.Sprintf("%d CNAME(s) to other targets skipped", c.Skipped)})
	}
	return fl
}
