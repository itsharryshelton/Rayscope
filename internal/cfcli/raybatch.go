package cfcli

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Batch Ray lookups: the service runs RayLookup per ID (bounded concurrency,
// zone resolution shared); this file holds the parsing and the summary rows.

// MaxRayBatch is the most Ray IDs one batch looks up.
const MaxRayBatch = 25

// RayBatch summarises several Ray lookups.
type RayBatch struct {
	Zone       string         `json:"zone,omitempty"`
	Rows       []RayBatchRow  `json:"rows"`
	Counts     map[string]int `json:"counts"` // rows per verdict outcome
	Invalid    []string       `json:"invalid,omitempty"`
	StartedAt  time.Time      `json:"startedAt"`
	DurationMs float64        `json:"durationMs"`
}

// RayBatchRow is one Ray ID's line in a batch.
type RayBatchRow struct {
	Input        string `json:"input"`
	RayID        string `json:"rayId,omitempty"`
	Colo         string `json:"colo,omitempty"`
	Time         string `json:"time,omitempty"`
	Method       string `json:"method,omitempty"`
	Host         string `json:"host,omitempty"`
	Path         string `json:"path,omitempty"`
	EdgeStatus   int    `json:"edgeStatus,omitempty"`
	OriginStatus *int   `json:"originStatus,omitempty"`
	Outcome      string `json:"outcome"`
	Level        string `json:"level"`
	Verdict      string `json:"verdict"`
	Rule         string `json:"rule,omitempty"`
	RuleSource   string `json:"ruleSource,omitempty"` // logs | likely | candidates
	Zone         string `json:"zone,omitempty"`
	HistoryID    string `json:"historyId,omitempty"`
	Error        string `json:"error,omitempty"`
}

var (
	listSep   = regexp.MustCompile(`[\s,;]+`)
	rayLabels = map[string]bool{"ray": true, "id": true, "id:": true, "rayid": true, "rayid:": true, "ray-id:": true, "cf-ray": true, "cf-ray:": true, "ray:": true}
)

// ParseRayList splits pasted text — one per line, comma or space separated,
// or "Ray ID: …" lines copied from error pages — into Ray IDs (normalised,
// deduplicated, in order). Anything else is returned as invalid.
func ParseRayList(text string) (ids, invalid []string) {
	seen := map[string]bool{}
	for _, tok := range listSep.Split(text, -1) {
		tok = strings.Trim(tok, "`'\"()[]")
		if tok == "" || rayLabels[strings.ToLower(tok)] {
			continue
		}
		id, colo, err := ParseRayID(tok)
		if err != nil {
			invalid = append(invalid, clip(tok, 40))
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		if colo != "" {
			id += "-" + colo
		}
		ids = append(ids, id)
	}
	return ids, invalid
}

// BatchRow reduces a lookup to its summary line.
func BatchRow(res *RayResult) RayBatchRow {
	row := RayBatchRow{Input: res.Input, RayID: res.RayID, Colo: res.Colo, Outcome: res.Verdict.Outcome, Level: res.Verdict.Level,
		Verdict: res.Verdict.Title, Zone: firstNonEmptyStr(res.Zone.Name, res.Zone.ID), Error: res.Error}
	if q := res.Request; q != nil {
		row.Time, row.Method, row.Host, row.Path, row.EdgeStatus, row.OriginStatus = q.Time, q.Method, q.Host, q.Path, q.EdgeStatus, q.OriginStatus
		if q.Colo != "" {
			row.Colo = q.Colo
		}
	}
	switch {
	case len(res.Rules) > 0:
		row.Rule, row.RuleSource = firstNonEmptyStr(res.Rules[0].Description, res.Rules[0].ID), "logs"
	case res.Request != nil && (res.Request.RuleDescription != "" || res.Request.RuleID != ""):
		row.Rule, row.RuleSource = firstNonEmptyStr(res.Request.RuleDescription, res.Request.RuleID), "logs"
	case len(res.Candidates) > 0:
		if c := likelyCandidate(res.Candidates); c != nil {
			row.Rule, row.RuleSource = firstNonEmptyStr(c.Description, c.ID), "likely"
		} else {
			row.Rule, row.RuleSource = fmt.Sprintf("%d candidate rules", len(res.Candidates)), "candidates"
		}
	}
	return row
}

// likelyCandidate is the candidate likelyRule names: the only one whose
// expression mentions the request, or the only one at all.
func likelyCandidate(cands []RayRule) *RayRule {
	var hit *RayRule
	n := 0
	for i := range cands {
		if len(cands[i].Mentions) > 0 {
			hit = &cands[i]
			n++
		}
	}
	switch {
	case n == 1:
		return hit
	case n == 0 && len(cands) == 1:
		return &cands[0]
	}
	return nil
}

// Tally counts rows by outcome.
func (b *RayBatch) Tally() {
	b.Counts = map[string]int{}
	for _, r := range b.Rows {
		b.Counts[firstNonEmptyStr(r.Outcome, "error")]++
	}
}

// Summary is a one-line description, e.g. "5 rays · 3 blocked · 2 ok · rules: Block WP ×3".
func (b *RayBatch) Summary() string {
	parts := []string{fmt.Sprintf("%d rays", len(b.Rows))}
	keys := make([]string, 0, len(b.Counts))
	for k := range b.Counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if b.Counts[keys[i]] != b.Counts[keys[j]] {
			return b.Counts[keys[i]] > b.Counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", b.Counts[k], strings.ReplaceAll(k, "_", " ")))
	}
	rules := map[string]int{}
	for _, r := range b.Rows {
		if r.Rule != "" && r.RuleSource != "candidates" {
			rules[r.Rule]++
		}
	}
	if len(rules) > 0 {
		names := make([]string, 0, len(rules))
		for k := range rules {
			names = append(names, k)
		}
		sort.Slice(names, func(i, j int) bool {
			return rules[names[i]] > rules[names[j]] || (rules[names[i]] == rules[names[j]] && names[i] < names[j])
		})
		var rs []string
		for _, n := range names[:min(3, len(names))] {
			rs = append(rs, fmt.Sprintf("%s ×%d", clip(n, 40), rules[n]))
		}
		parts = append(parts, "rules: "+strings.Join(rs, ", "))
	}
	if len(b.Invalid) > 0 {
		parts = append(parts, fmt.Sprintf("%d invalid", len(b.Invalid)))
	}
	return strings.Join(parts, " · ")
}

// ResolveZone maps a zone id, zone name or hostname to its zone, using known
// zones first and the cf CLI (zones get / zones list, GETs) otherwise.
func (r *Runner) ResolveZone(ctx context.Context, o Options, zone string, known []RayZone) (*RayZone, error) {
	return r.resolveZone(ctx, o, zone, known)
}
