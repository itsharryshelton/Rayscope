// Package report builds a customer-facing report from history entries, as
// Markdown or a standalone HTML page.
//
// The report is built as a format-neutral model (facts, lines, tables and
// notes per entry), then secrets are scrubbed from every string and, by
// default, every non-Cloudflare IP is replaced with a stable placeholder
// ("origin-1", "origin-2"…): origin IPs are sensitive, and a report that
// leaks one recreates the Cloudflare-bypass risk it may be warning about.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/har"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

// Options control a report.
type Options struct {
	Title           string
	Customer        string    // display name
	From, To        time.Time // period; zero = taken from the entries
	RedactOriginIPs bool
	GeneratedAt     time.Time // zero = now
}

// Report is the format-neutral report model.
type Report struct {
	Title       string    `json:"title"`
	Customer    string    `json:"customer,omitempty"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	GeneratedAt time.Time `json:"generatedAt"`
	Redacted    bool      `json:"originIpsRedacted"`
	RedactedIPs int       `json:"redactedIps"`
	Overview    []Fact    `json:"overview"`
	Sections    []Section `json:"sections"`
	Rays        []RayRow  `json:"rays,omitempty"`
}

// Fact is one labelled value. Level (ok|warn|bad) colours it.
type Fact struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Level string `json:"level,omitempty"`
}

// Table is a titled grid of text.
type Table struct {
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
	Note    string     `json:"note,omitempty"`
}

// Note is an annotation from history.
type Note struct {
	Author    string    `json:"author"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"createdAt"`
}

// Section is one history entry.
type Section struct {
	ID        string    `json:"id"`
	Anchor    string    `json:"anchor"`
	Kind      string    `json:"kind"`
	KindLabel string    `json:"kindLabel"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary,omitempty"`
	Status    string    `json:"status"` // ok | warn | bad
	Source    string    `json:"source,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	Facts     []Fact    `json:"facts,omitempty"`
	Lines     []string  `json:"lines,omitempty"`
	Tables    []Table   `json:"tables,omitempty"`
	Notes     []Note    `json:"notes,omitempty"`
}

// RayRow is one Cloudflare Ray ID in the appendix.
type RayRow struct {
	RayID    string   `json:"rayId"`
	Colo     string   `json:"colo,omitempty"`
	Sections []string `json:"sections"` // section titles
	Anchors  []string `json:"anchors"`
}

var kindLabels = map[string]string{
	"request": "HTTP request", "matrix": "403 / WAF matrix", "compare": "Comparison", "ray": "Ray ID lookup",
	"exposure": "Origin exposure", "suite": "Test suite", "har": "HAR import", "tls": "TLS", "dns": "DNS",
	"trace": "CF trace", "nmap": "Port scan", "cf": "Cloudflare pull", "report": "Report",
}

// KindLabel names an entry kind for readers.
func KindLabel(kind string) string {
	if l, ok := kindLabels[kind]; ok {
		return l
	}
	return kind
}

// Build turns full history entries (with data) into a report.
func Build(entries []store.Entry, opt Options) *Report {
	r := &Report{Title: strings.TrimSpace(opt.Title), Customer: opt.Customer, From: opt.From, To: opt.To, GeneratedAt: opt.GeneratedAt}
	if r.GeneratedAt.IsZero() {
		r.GeneratedAt = time.Now()
	}
	if r.Title == "" {
		r.Title = "Edge review"
		if r.Customer != "" {
			r.Title += " — " + r.Customer
		}
	}
	sorted := append([]store.Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].CreatedAt.Before(sorted[j].CreatedAt) })
	rays := &rayCollector{byID: map[string]*RayRow{}}
	kinds := map[string]int{}
	statuses := map[string]int{}
	for i, e := range sorted {
		sec := buildSection(e, i+1, rays)
		r.Sections = append(r.Sections, sec)
		kinds[sec.KindLabel]++
		statuses[sec.Status]++
	}
	if len(sorted) > 0 {
		if r.From.IsZero() {
			r.From = sorted[0].CreatedAt
		}
		if r.To.IsZero() {
			r.To = sorted[len(sorted)-1].CreatedAt
		}
	}
	r.Rays = rays.rows()
	r.Overview = overview(len(sorted), kinds, statuses, len(r.Rays))

	// Secrets out of every string, then IPs.
	r.mapStrings(har.ScrubText)
	if opt.RedactOriginIPs {
		ipr := newIPRedactor()
		r.mapStrings(ipr.Redact)
		r.Redacted = true
		r.RedactedIPs = ipr.Count()
	}
	return r
}

func overview(n int, kinds, statuses map[string]int, rays int) []Fact {
	var ks []string
	for k, c := range kinds {
		ks = append(ks, fmt.Sprintf("%d %s", c, k))
	}
	sort.Strings(ks)
	out := []Fact{{Label: "Runs", Value: fmt.Sprintf("%d", n)}}
	if len(ks) > 0 {
		out = append(out, Fact{Label: "Kinds", Value: strings.Join(ks, " · ")})
	}
	lvl := "ok"
	if statuses["bad"] > 0 {
		lvl = "bad"
	} else if statuses["warn"] > 0 {
		lvl = "warn"
	}
	out = append(out, Fact{Label: "Outcome", Value: fmt.Sprintf("%d ok · %d warning · %d problem", statuses["ok"], statuses["warn"], statuses["bad"]), Level: lvl})
	if rays > 0 {
		out = append(out, Fact{Label: "Cloudflare Ray IDs", Value: fmt.Sprintf("%d (see appendix)", rays)})
	}
	return out
}

// mapStrings applies f to every text field of the report.
func (r *Report) mapStrings(f func(string) string) {
	r.Title, r.Customer = f(r.Title), f(r.Customer)
	mapFacts(r.Overview, f)
	for i := range r.Sections {
		s := &r.Sections[i]
		s.Title, s.Summary, s.Source = f(s.Title), f(s.Summary), f(s.Source)
		mapFacts(s.Facts, f)
		for j := range s.Lines {
			s.Lines[j] = f(s.Lines[j])
		}
		for j := range s.Tables {
			t := &s.Tables[j]
			t.Title, t.Note = f(t.Title), f(t.Note)
			for k := range t.Columns {
				t.Columns[k] = f(t.Columns[k])
			}
			for _, row := range t.Rows {
				for k := range row {
					row[k] = f(row[k])
				}
			}
		}
		for j := range s.Notes {
			s.Notes[j].Author, s.Notes[j].Text = f(s.Notes[j].Author), f(s.Notes[j].Text)
		}
	}
	for i := range r.Rays {
		r.Rays[i].RayID, r.Rays[i].Colo = f(r.Rays[i].RayID), f(r.Rays[i].Colo)
		for j := range r.Rays[i].Sections {
			r.Rays[i].Sections[j] = f(r.Rays[i].Sections[j])
		}
	}
}

func mapFacts(fs []Fact, f func(string) string) {
	for i := range fs {
		fs[i].Label, fs[i].Value = f(fs[i].Label), f(fs[i].Value)
	}
}

// ---- Ray ID appendix ----

type rayCollector struct {
	order []string
	byID  map[string]*RayRow
}

func (c *rayCollector) add(ray, colo string, sec *Section) {
	ray = strings.TrimSpace(ray)
	if ray == "" {
		return
	}
	row := c.byID[ray]
	if row == nil {
		row = &RayRow{RayID: ray, Colo: colo}
		c.byID[ray] = row
		c.order = append(c.order, ray)
	}
	if row.Colo == "" {
		row.Colo = colo
	}
	for _, a := range row.Anchors {
		if a == sec.Anchor {
			return
		}
	}
	row.Sections = append(row.Sections, sec.Title)
	row.Anchors = append(row.Anchors, sec.Anchor)
}

func (c *rayCollector) rows() []RayRow {
	out := make([]RayRow, 0, len(c.order))
	for _, id := range c.order {
		out = append(out, *c.byID[id])
	}
	return out
}

// ---- sections ----

func buildSection(e store.Entry, n int, rays *rayCollector) Section {
	st := e.Status
	if st != "ok" && st != "warn" && st != "bad" {
		st = "info"
	}
	sec := Section{ID: e.ID, Anchor: fmt.Sprintf("entry-%d", n), Kind: e.Kind, KindLabel: KindLabel(e.Kind), Title: e.Title,
		Summary: e.Summary, Status: st, Source: sourceLabel(e.Source), CreatedAt: e.CreatedAt}
	for _, nt := range e.Notes {
		sec.Notes = append(sec.Notes, Note{Author: authorLabel(nt.Author), Text: nt.Text, CreatedAt: nt.CreatedAt})
	}
	if len(e.Data) == 0 {
		return sec
	}
	switch e.Kind {
	case "request":
		var r probe.RequestResult
		if json.Unmarshal(e.Data, &r) == nil {
			requestSection(&sec, &r, rays)
		}
	case "matrix":
		var r probe.MatrixResult
		if json.Unmarshal(e.Data, &r) == nil {
			matrixSection(&sec, &r, rays)
		}
	case "compare":
		var r probe.CompareResult
		if json.Unmarshal(e.Data, &r) == nil {
			compareSection(&sec, &r, rays)
		}
	case "ray":
		var r cfcli.RayResult
		if json.Unmarshal(e.Data, &r) == nil {
			raySection(&sec, &r, rays)
		}
	case "exposure":
		var r exposure.Result
		if json.Unmarshal(e.Data, &r) == nil {
			exposureSection(&sec, &r)
		}
	case "suite":
		var r suite.Run
		if json.Unmarshal(e.Data, &r) == nil {
			suiteSection(&sec, &r, rays)
		}
	case "har":
		var r har.Result
		if json.Unmarshal(e.Data, &r) == nil {
			harSection(&sec, &r, rays)
		}
	}
	return sec
}

func sourceLabel(s string) string {
	switch s {
	case "mcp":
		return "Claude Code"
	case "cli":
		return "CLI"
	case "app", "":
		return "app"
	}
	return s
}

func authorLabel(a string) string {
	switch a {
	case "claude":
		return "Claude"
	case "you", "":
		return "engineer"
	}
	return a
}

func (s *Section) fact(label, value, level string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	s.Facts = append(s.Facts, Fact{Label: label, Value: value, Level: level})
}

func statusText(code int, text string) string {
	if code == 0 {
		return "no response"
	}
	t := strings.TrimSpace(text)
	if t == "" {
		return strconv.Itoa(code)
	}
	if !strings.HasPrefix(t, strconv.Itoa(code)) {
		t = strconv.Itoa(code) + " " + t
	}
	return t
}

func statusLevel(code int) string {
	switch {
	case code == 0 || code >= 400:
		return "bad"
	case code >= 300:
		return "warn"
	}
	return "ok"
}

func blockText(b *probe.BlockInfo) string {
	if b == nil || !b.Blocked {
		return ""
	}
	t := strings.TrimSpace(b.Vendor + " · " + b.Kind)
	if b.Code != "" {
		t += " — " + b.Code
	}
	switch b.Source {
	case "edge":
		t += " (generated at the edge)"
	case "origin":
		t += " (generated by the origin)"
	}
	return t
}

func rayText(ray, colo, coloName string) string {
	if ray == "" {
		return ""
	}
	if colo == "" {
		return ray
	}
	if coloName != "" {
		return fmt.Sprintf("%s (%s — %s)", ray, colo, coloName)
	}
	return fmt.Sprintf("%s (%s)", ray, colo)
}

func headerValue(hs []probe.Header, name string) string {
	var vals []string
	for _, h := range hs {
		if strings.EqualFold(h.Name, name) {
			vals = append(vals, h.Value)
		}
	}
	return strings.Join(vals, ", ")
}

func ms(v float64) string { return fmt.Sprintf("%.0f ms", v) }

func clip(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

func requestSection(s *Section, r *probe.RequestResult, rays *rayCollector) {
	hop := r.Final()
	s.fact("Request", strings.TrimSpace(r.Spec.Method+" "+r.Spec.URL), "")
	if r.Spec.ResolveIP != "" {
		s.fact("Pinned to", r.Spec.ResolveIP, "")
	}
	if hop == nil {
		s.fact("Result", firstNonEmpty(r.Error, "no response"), "bad")
		return
	}
	if len(r.Hops) > 1 {
		s.fact("Final URL", hop.URL, "")
	}
	s.fact("Status", statusText(hop.Status, hop.StatusText), statusLevel(hop.Status))
	d := hop.Detect
	stack := strings.Join(d.Stack, " → ")
	s.fact("Edge / stack", firstNonEmpty(stack, d.CDN), "")
	s.fact("Server", d.Server, "")
	s.fact("Ray ID", rayText(d.RayID, d.Colo, d.ColoName), "")
	s.fact("Cache", d.CacheStatus, "")
	s.fact("cf-mitigated", headerValue(hop.Headers, "cf-mitigated"), "warn")
	s.fact("Blocked", blockText(d.Block), "bad")
	if hop.RemoteIP != "" {
		v := hop.RemoteIP
		if hop.RemoteIsCF {
			v += " (Cloudflare)"
		}
		s.fact("Connected to", v, "")
	}
	if t := hop.TLS; t != nil {
		s.fact("TLS", strings.Trim(t.Version+" · "+t.Cipher, " ·"), "")
	}
	if hop.Timing.TotalMs > 0 {
		s.fact("Timing", fmt.Sprintf("%s total · %s to first byte", ms(hop.Timing.TotalMs), ms(hop.Timing.FirstByteMs)), "")
	}
	if d.Block != nil && d.Block.Blocked && d.Block.Detail != "" {
		s.Lines = append(s.Lines, d.Block.Detail)
	}
	if r.Error != "" {
		s.Lines = append(s.Lines, "Error: "+r.Error)
	}
	if len(r.Hops) > 1 {
		t := Table{Title: "Redirect chain", Columns: []string{"#", "Status", "URL", "Edge", "Ray ID"}}
		for i, h := range r.Hops {
			t.Rows = append(t.Rows, []string{strconv.Itoa(i + 1), statusText(h.Status, ""), h.URL, h.Detect.CDN, h.Detect.RayID})
		}
		s.Tables = append(s.Tables, t)
	}
	for _, h := range r.Hops {
		rays.add(h.Detect.RayID, h.Detect.Colo, s)
	}
}

func matrixSection(s *Section, r *probe.MatrixResult, rays *rayCollector) {
	s.fact("URL", r.Spec.Base.URL, "")
	blocked := 0
	for _, row := range r.Rows {
		if row.Block != nil && row.Block.Blocked {
			blocked++
		}
	}
	lvl := "ok"
	if blocked > 0 {
		lvl = "bad"
	}
	s.fact("Clients tested", strconv.Itoa(len(r.Rows)), "")
	s.fact("Blocked or challenged", strconv.Itoa(blocked), lvl)
	t := Table{Title: "Client matrix", Columns: []string{"Client", "Method", "HTTP", "Status", "Result", "cf-mitigated", "Colo", "Ray ID", "Cache", "Page title"}}
	for _, row := range r.Rows {
		res := "allowed"
		if b := row.Block; b != nil && b.Blocked {
			res = strings.TrimSpace(b.Kind + " " + b.Code)
			if b.Source != "" {
				res += " (" + b.Source + ")"
			}
		} else if row.Error != "" {
			res = "error: " + clip(row.Error, 80)
		}
		t.Rows = append(t.Rows, []string{row.Label, row.Method, row.HTTPVersion, statusText(row.Status, ""), res, row.Mitigated, row.Colo, row.RayID, row.CacheStatus, clip(row.Title, 80)})
		rays.add(row.RayID, row.Colo, s)
	}
	s.Tables = append(s.Tables, t)
}

func compareSection(s *Section, r *probe.CompareResult, rays *rayCollector) {
	side := func(label string, rr *probe.RequestResult) {
		if rr == nil {
			return
		}
		h := rr.Final()
		if h == nil {
			s.fact(label, "no response: "+rr.Error, "bad")
			return
		}
		parts := []string{statusText(h.Status, "")}
		if st := strings.Join(h.Detect.Stack, " → "); st != "" {
			parts = append(parts, st)
		}
		if h.RemoteIP != "" {
			parts = append(parts, "via "+h.RemoteIP)
		}
		if b := blockText(h.Detect.Block); b != "" {
			parts = append(parts, b)
		}
		s.fact(label, strings.Join(parts, " · "), statusLevel(h.Status))
		rays.add(h.Detect.RayID, h.Detect.Colo, s)
	}
	side(firstNonEmpty(r.LabelA, "A"), r.A)
	side(firstNonEmpty(r.LabelB, "B"), r.B)
	if r.BodySame {
		s.fact("Body", "identical", "ok")
	} else {
		s.fact("Body", "different", "warn")
	}
	t := Table{Title: "Header differences", Columns: []string{"Header", firstNonEmpty(r.LabelA, "A"), firstNonEmpty(r.LabelB, "B"), "State"}}
	volatile := 0
	for _, d := range r.Headers {
		if d.State == "same" {
			continue
		}
		if d.Volatile && d.State == "diff" {
			volatile++
			continue
		}
		t.Rows = append(t.Rows, []string{d.Name, clip(har.SanitiseHeader(d.Name, d.A), 160), clip(har.SanitiseHeader(d.Name, d.B), 160), d.State})
	}
	if volatile > 0 {
		t.Note = fmt.Sprintf("%d volatile headers (per-request IDs, cookies) differ as expected and are not listed.", volatile)
	}
	if len(t.Rows) > 0 || t.Note != "" {
		s.Tables = append(s.Tables, t)
	}
}

func raySection(s *Section, r *cfcli.RayResult, rays *rayCollector) {
	v := r.Verdict
	s.fact("Ray ID", rayText(r.RayID, r.Colo, r.ColoName), "")
	s.fact("Zone", firstNonEmpty(r.Zone.Name, r.Zone.ID), "")
	s.fact("Verdict", v.Title, levelOf(v.Level))
	switch v.By {
	case "edge":
		s.fact("Response from", "Cloudflare (edge)", "")
	case "origin":
		s.fact("Response from", "origin", "")
	}
	if q := r.Request; q != nil {
		s.fact("Time", q.Time, "")
		req := strings.TrimSpace(q.Method + " " + q.Host + q.Path)
		if q.Query != "" {
			req += "?" + strings.TrimPrefix(q.Query, "?")
		}
		s.fact("Request", req, "")
		if q.EdgeStatus > 0 {
			s.fact("Edge status", strconv.Itoa(q.EdgeStatus), statusLevel(q.EdgeStatus))
		}
		if q.OriginStatus != nil {
			if *q.OriginStatus == 0 {
				s.fact("Origin status", "origin not contacted", "")
			} else {
				s.fact("Origin status", strconv.Itoa(*q.OriginStatus), statusLevel(*q.OriginStatus))
			}
		}
		s.fact("Security action", q.SecurityAction, "warn")
		s.fact("Security source", q.SecuritySource, "")
		s.fact("Rule", strings.Trim(q.RuleID+" · "+q.RuleDescription, " ·"), "")
		s.fact("Client", strings.Trim(strings.Join([]string{q.ClientIP, q.ClientCountry, asn(q.ClientASN)}, " · "), " ·"), "")
		s.fact("Colo", q.Colo, "")
		s.fact("Cache", q.CacheStatus, "")
	}
	if v.Detail != "" {
		s.Lines = append(s.Lines, v.Detail)
	}
	s.Lines = append(s.Lines, r.Notes...)
	ruleTable := func(title string, rules []cfcli.RayRule, note string) {
		if len(rules) == 0 {
			return
		}
		t := Table{Title: title, Columns: []string{"Rule", "Action", "Phase", "Expression"}, Note: note}
		for _, ru := range rules {
			t.Rows = append(t.Rows, []string{firstNonEmpty(ru.Description, ru.ID), ru.Action, ru.Phase, clip(ru.Expression, 240)})
		}
		s.Tables = append(s.Tables, t)
	}
	ruleTable("Rule that acted", r.Rules, "From the logs, with its current definition.")
	ruleTable("Candidate rules", r.Candidates, "No log names the rule on this plan; these enabled rules have the same action and are candidates, not confirmed.")
	if len(r.Events) > 0 {
		t := Table{Title: "Security events", Columns: []string{"Time", "Action", "Source", "Rule", "Description"}}
		for _, e := range r.Events {
			t.Rows = append(t.Rows, []string{e.Time, e.Action, firstNonEmpty(e.SourceName, e.Source), e.RuleID, e.Description})
		}
		s.Tables = append(s.Tables, t)
	}
	rays.add(r.RayID, r.Colo, s)
}

func asn(a string) string {
	if a == "" || strings.HasPrefix(strings.ToUpper(a), "AS") {
		return a
	}
	return "AS" + a
}

func levelOf(l string) string {
	switch l {
	case "ok", "warn", "bad":
		return l
	}
	return ""
}

func exposureSection(s *Section, r *exposure.Result) {
	s.fact("Host", r.Host, "")
	edge := firstNonEmpty(r.EdgeCDN, "unknown")
	if r.BehindCF {
		edge = "Cloudflare"
	}
	if r.EdgeStatus > 0 {
		edge += " · " + strconv.Itoa(r.EdgeStatus)
	}
	s.fact("Edge", edge, "")
	if r.Error != "" {
		s.fact("Error", r.Error, "bad")
		return
	}
	c := r.Counts()
	switch {
	case c.Exposed > 0:
		s.fact("Finding", fmt.Sprintf("origin exposed — %d of %d IP(s) serve the site directly", c.Exposed, c.Tested), "bad")
	case c.Reachable+c.Inconclusive > 0:
		s.fact("Finding", "an origin IP answers off-Cloudflare", "warn")
	case c.Tested > 0 && c.Protected == c.Tested:
		s.fact("Finding", "origin protected", "ok")
	case c.Tested > 0:
		s.fact("Finding", "no direct response on :443/:80 from the test location (not proof of an allow-list)", "")
	}
	t := Table{Title: "Candidate origin IPs", Columns: []string{"IP", "Verdict", "HTTPS :443", "HTTP :80", "Detail"}}
	for _, o := range r.Origins {
		port := func(p int) string {
			for _, pp := range o.Ports {
				if pp.Port != p {
					continue
				}
				if !pp.Reached {
					return "no response"
				}
				out := statusText(pp.Status, "")
				if pp.ServesSiteBody {
					out += " · same page as edge"
				}
				if pp.ViaCloudflare {
					out += " · via Cloudflare"
				}
				return out
			}
			return ""
		}
		t.Rows = append(t.Rows, []string{o.IP, o.Verdict, port(443), port(80), clip(o.Detail, 200)})
	}
	if len(t.Rows) > 0 {
		s.Tables = append(s.Tables, t)
	}
	if r.Exposed {
		s.Lines = append(s.Lines, "Exposed origins let anyone bypass Cloudflare's WAF, rate limiting and bot management. Fix: allow only Cloudflare's IP ranges at the origin firewall, enable Authenticated Origin Pulls, or connect the origin through a Cloudflare Tunnel.")
	}
}

func suiteSection(s *Section, r *suite.Run, rays *rayCollector) {
	s.fact("Suite", r.SuiteName, "")
	if r.Failed > 0 {
		s.fact("Result", "FAIL", "bad")
	} else {
		s.fact("Result", "PASS", "ok")
	}
	s.fact("Tests", fmt.Sprintf("%d passed · %d failed · %d skipped · %s", r.Passed, r.Failed, r.Skipped, ms(r.DurationMs)), "")
	t := Table{Title: "Tests", Columns: []string{"Test", "Result", "Status", "Colo", "Ray ID", "Failed checks"}}
	for _, tr := range r.Results {
		res := "PASS"
		switch {
		case tr.Skipped:
			res = "SKIP"
		case !tr.Pass:
			res = "FAIL"
		}
		var fails []string
		for _, c := range tr.Checks {
			if !c.Pass {
				f := c.Desc
				if c.Actual != "" {
					f += " (got " + clip(c.Actual, 80) + ")"
				}
				fails = append(fails, f)
			}
		}
		st := ""
		if !tr.Skipped {
			st = statusText(tr.Status, "")
		}
		t.Rows = append(t.Rows, []string{tr.Name, res, st, tr.Colo, tr.RayID, strings.Join(fails, "; ")})
		rays.add(tr.RayID, tr.Colo, s)
	}
	if len(t.Rows) > 0 {
		s.Tables = append(s.Tables, t)
	}
}

func harSection(s *Section, r *har.Result, rays *rayCollector) {
	sm := r.Summary
	s.fact("File", r.Name, "")
	s.fact("Requests", fmt.Sprintf("%d across %d hosts", sm.Requests, len(sm.Hosts)), "")
	lvl := func(n int, l string) string {
		if n > 0 {
			return l
		}
		return "ok"
	}
	s.fact("Blocked or challenged", strconv.Itoa(len(sm.Blocked)), lvl(len(sm.Blocked), "bad"))
	s.fact("Cloudflare 52x origin errors", strconv.Itoa(len(sm.OriginErrors)), lvl(len(sm.OriginErrors), "bad"))
	s.fact("Failed or 5xx", strconv.Itoa(len(sm.Errors)), lvl(len(sm.Errors), "warn"))
	s.fact(fmt.Sprintf("Slow (wait over %.0f ms)", r.SlowMs), strconv.Itoa(len(sm.Slow)), lvl(len(sm.Slow), "warn"))
	s.fact("Ray IDs", strconv.Itoa(len(sm.Rays)), "")
	s.Lines = append(s.Lines, "Imported from a browser HAR export. Cookies, credentials, tokens in URLs and all request and response bodies were removed on import.")
	notable := map[int]string{}
	var order []int
	mark := func(idx []int, why func(e *har.Entry) string) {
		for _, i := range idx {
			e := r.ByIndex(i)
			if e == nil {
				continue
			}
			if _, seen := notable[i]; !seen {
				order = append(order, i)
				notable[i] = why(e)
			} else {
				notable[i] += "; " + why(e)
			}
		}
	}
	mark(sm.Blocked, func(e *har.Entry) string { return strings.TrimPrefix(blockText(e.Block), " · ") })
	mark(sm.OriginErrors, func(e *har.Entry) string { return "origin error " + strconv.Itoa(e.Status) })
	mark(sm.Errors, func(e *har.Entry) string {
		if e.Status == 0 {
			return "no response " + e.Error
		}
		return "server error"
	})
	mark(sm.Slow, func(e *har.Entry) string { return fmt.Sprintf("slow: %.0f ms wait", e.Timings.Wait) })
	sort.Ints(order)
	if len(order) == 0 {
		return
	}
	t := Table{Title: "Notable requests", Columns: []string{"#", "Method", "URL", "Status", "Finding", "Ray ID"}}
	for k, i := range order {
		if k >= 60 {
			t.Note = fmt.Sprintf("%d more not shown.", len(order)-k)
			break
		}
		e := r.ByIndex(i)
		t.Rows = append(t.Rows, []string{strconv.Itoa(i), e.Method, clip(e.URL, 120), statusText(e.Status, ""), strings.TrimSpace(notable[i]), e.RayID})
		rays.add(e.RayID, e.Colo, s)
	}
	s.Tables = append(s.Tables, t)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
