package cfcli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// Turning "candidates" into "matched by simulation": when analytics found a
// request but no log names the rule, the request (URL, method, user agent,
// country, bot score) can be replayed through the request tracer against the
// zone's current configuration. The result is labelled as a simulation; the
// configuration may have changed since the request was made.

// ShouldSimulate reports whether a Ray lookup would gain from a simulation:
// the request was found but no log names the rule that acted.
func ShouldSimulate(res *RayResult) bool {
	return res != nil && res.Error == "" && res.Request != nil && res.Request.Host != "" && len(res.Rules) == 0
}

// RayTraceRequest builds the simulation of a looked-up request from what the
// logs recorded. Values that don't pass the tracer's validation (an exotic
// user agent, a country code like XX) are left out rather than failing.
func RayTraceRequest(res *RayResult) (TraceRequest, bool) {
	if res == nil || res.Request == nil || res.Request.Host == "" {
		return TraceRequest{}, false
	}
	q := res.Request
	scheme := "https"
	for _, s := range res.Sources {
		if s.found() {
			if v := strings.ToLower(str(lowerKeys(primaryRow(s.Rows))["clientrequestscheme"])); v == "http" || v == "https" {
				scheme = v
				break
			}
		}
	}
	path := q.Path
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	u := scheme + "://" + strings.ToLower(q.Host) + escapeURLPart(path)
	if qs := strings.TrimPrefix(q.Query, "?"); qs != "" {
		u += "?" + escapeURLPart(qs)
	}
	t := TraceRequest{URL: u, Method: strings.ToUpper(q.Method)}
	if !contains(TraceMethods, t.Method) {
		t.Method = "GET"
	}
	if p := traceProtocols[strings.ToLower(q.Protocol)]; p != "" {
		t.Protocol = p
	}
	if ua := q.UserAgent; ua != "" && len(ua) <= maxHeaderValue && headerValue.MatchString(ua) {
		t.Headers = []TraceHeader{{Name: "user-agent", Value: ua}}
	}
	if c := strings.ToUpper(q.ClientCountry); countryCode.MatchString(c) {
		t.Country = c
	}
	if n, err := strconv.Atoi(q.BotScore); err == nil && n >= 1 && n <= 99 {
		t.BotScore = n
	}
	return t, true
}

// ApplySimulation attaches a simulation to a Ray lookup: it records which
// candidate rules the simulation matched and adds a note and a flag saying
// what the simulation found, labelled as such.
func ApplySimulation(res *RayResult, sim *TraceResult) {
	if res == nil || sim == nil {
		return
	}
	res.Simulation = sim
	if sim.Error != "" {
		res.Notes = append(res.Notes, "Simulation (request tracer) didn't run: "+sim.Error)
		return
	}
	matched := map[string]bool{}
	for _, m := range sim.Matched {
		if m.RuleID != "" {
			matched[m.RuleID] = true
		}
	}
	var confirmed []RayRule
	for _, c := range res.Candidates {
		if matched[c.ID] {
			sim.Confirms = append(sim.Confirms, c.ID)
			confirmed = append(confirmed, c)
		}
	}
	note := "Simulation against the CURRENT configuration (not necessarily the one in force when this request was made): "
	switch a := sim.Acting; {
	case a != nil:
		note += lowerFirst(sim.Title) + "."
		if a.RuleID != "" && containsRule(confirmed, a.RuleID) {
			note += " That is one of the candidates, so it is the likely rule — matched by simulation, not by a log."
			res.Flags = append(res.Flags, probe.Flag{Level: "warn", Text: "Matched by simulation: " + firstNonEmptyStr(a.Description, a.RuleID)})
		} else {
			res.Flags = append(res.Flags, probe.Flag{Level: "info", Text: "Simulation: " + sim.Outcome})
		}
	default:
		note += lowerFirst(sim.Title) + ". The rule may have changed since, or the action came from something the tracer doesn't model (Security Level, Bot Fight Mode, a rate-limit counter)."
		res.Flags = append(res.Flags, probe.Flag{Level: "info", Text: "Simulation: no blocking rule now"})
	}
	res.Notes = append(res.Notes, note)
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// escapeURLPart percent-encodes what a logged path or query may hold but a
// URL may not: spaces, control characters, non-ASCII bytes and '#'.
func escapeURLPart(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '#' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func containsRule(rs []RayRule, id string) bool {
	for _, r := range rs {
		if r.ID == id {
			return true
		}
	}
	return false
}
