package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/report"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// ReportSpec selects history entries for a customer-facing report.
type ReportSpec struct {
	IDs             []string `json:"ids,omitempty" jsonschema:"history entry ids to include; when empty the customer / since / until filter selects entries"`
	Customer        string   `json:"customer,omitempty" jsonschema:"customer id: filters entries (without ids) and names the customer in the report"`
	Since           string   `json:"since,omitempty" jsonschema:"start of the period: a duration back from now (7d, 24h, 90m), a date (2026-11-01) or an RFC 3339 time; default 7d when no ids are given"`
	Until           string   `json:"until,omitempty" jsonschema:"end of the period, same formats; default now"`
	Title           string   `json:"title,omitempty" jsonschema:"report title; default 'Edge review — <customer>'"`
	Format          string   `json:"format,omitempty" jsonschema:"md (default) or html"`
	RedactOriginIPs *bool    `json:"redactOriginIps,omitempty" jsonschema:"replace every non-Cloudflare IP with origin-1, origin-2…; default true"`
	Save            bool     `json:"save,omitempty" jsonschema:"also save the report in the data directory's reports folder (and record it in history)"`
	Limit           int      `json:"limit,omitempty" jsonschema:"most entries to include, newest kept; default and maximum 200"`
}

// ReportResult is a rendered report.
type ReportResult struct {
	Title       string    `json:"title"`
	Customer    string    `json:"customer,omitempty"`
	Format      string    `json:"format"`
	Content     string    `json:"content"`
	Path        string    `json:"path,omitempty"`
	Entries     int       `json:"entries"`
	EntryIDs    []string  `json:"entryIds"`
	RayIDs      int       `json:"rayIds"`
	Redacted    bool      `json:"originIpsRedacted"`
	RedactedIPs int       `json:"redactedIps"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	Warnings    []string  `json:"warnings,omitempty"`
}

// ReportRun is a report plus its history id (set only when it was saved).
type ReportRun struct {
	HistoryID string        `json:"historyId,omitempty"`
	Result    *ReportResult `json:"result"`
}

// MaxReportEntries caps one report.
const MaxReportEntries = 200

// ReportsDir is where saved reports go.
func (s *Service) ReportsDir() string { return filepath.Join(s.Store.Dir, "reports") }

// BuildReport renders a report from history. Origin IPs are redacted unless
// RedactOriginIPs is explicitly false; request secrets are always scrubbed.
// With Save, the report is written to the data directory's reports folder
// only (never an arbitrary path) and recorded in history.
func (s *Service) BuildReport(spec ReportSpec) (*ReportRun, error) {
	now := time.Now()
	format := report.NormaliseFormat(spec.Format)
	entries, from, to, warns, err := s.reportEntries(spec, now)
	if err != nil {
		return nil, err
	}
	custID := strings.TrimSpace(spec.Customer)
	if custID == "-" {
		custID = ""
	}
	if custID == "" {
		custID = commonCustomer(entries)
	}
	custName := custID
	if custID != "" {
		if c, err := s.Store.GetCustomer(custID); err == nil {
			custName = c.Name
		}
	}
	redact := spec.RedactOriginIPs == nil || *spec.RedactOriginIPs
	rep := report.Build(entries, report.Options{Title: spec.Title, Customer: custName, From: from, To: to, RedactOriginIPs: redact, GeneratedAt: now})
	content, err := report.Render(rep, format)
	if err != nil {
		return nil, err
	}
	res := &ReportResult{Title: rep.Title, Customer: custName, Format: format, Content: content, Entries: len(entries),
		RayIDs: len(rep.Rays), Redacted: rep.Redacted, RedactedIPs: rep.RedactedIPs, From: rep.From, To: rep.To, Warnings: warns, EntryIDs: []string{}}
	for _, e := range entries {
		res.EntryIDs = append(res.EntryIDs, e.ID)
	}
	if !redact {
		res.Warnings = append(res.Warnings, "origin IPs are NOT redacted — check before sharing")
	}
	run := &ReportRun{Result: res}
	if spec.Save {
		path, err := s.saveReport(content, format, firstNonEmpty(custID, "all"), now)
		if err != nil {
			return nil, err
		}
		res.Path = path
		st := "ok"
		if !redact {
			st = "warn"
		}
		e := store.Entry{Kind: "report", Title: "Report · " + rep.Title, Target: path, Customer: custID, Status: st, CreatedAt: now,
			Summary: fmt.Sprintf("%d entries · %d Ray IDs · %s · %s", len(entries), len(rep.Rays), format, filepath.Base(path))}
		run.HistoryID = s.save(e, res)
	}
	return run, nil
}

func (s *Service) reportEntries(spec ReportSpec, now time.Time) ([]store.Entry, time.Time, time.Time, []string, error) {
	var from, to time.Time
	var warns []string
	limit := spec.Limit
	if limit <= 0 || limit > MaxReportEntries {
		limit = MaxReportEntries
	}
	parse := func(v string) (time.Time, error) { return report.ParseWhen(v, now) }
	var err error
	if from, err = parse(spec.Since); err != nil {
		return nil, from, to, nil, err
	}
	if to, err = parse(spec.Until); err != nil {
		return nil, from, to, nil, err
	}

	if len(spec.IDs) > 0 {
		seen := map[string]bool{}
		var out []store.Entry
		for _, id := range spec.IDs {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			e, err := s.Store.Get(id)
			if err != nil {
				return nil, from, to, nil, err
			}
			out = append(out, *e)
		}
		if len(out) == 0 {
			return nil, from, to, nil, errors.New("no history ids given")
		}
		if len(out) > limit {
			return nil, from, to, nil, fmt.Errorf("%d entries selected; a report takes at most %d", len(out), limit)
		}
		return out, from, to, nil, nil
	}

	if from.IsZero() {
		from = now.AddDate(0, 0, -7)
	}
	if to.IsZero() {
		to = now
	}
	if !to.After(from) {
		return nil, from, to, nil, fmt.Errorf("the period is empty: %s is not before %s", from.Format(time.RFC3339), to.Format(time.RFC3339))
	}
	scan := s.Store.MaxHistory
	if scan <= 0 {
		scan = 1000
	}
	list, err := s.Store.List(store.ListOptions{Limit: scan, Customer: strings.TrimSpace(spec.Customer)})
	if err != nil {
		return nil, from, to, nil, err
	}
	var ids []string
	for _, m := range list { // newest first
		if m.Kind == "report" || m.CreatedAt.Before(from) || m.CreatedAt.After(to) {
			continue
		}
		ids = append(ids, m.ID)
	}
	if len(ids) > limit {
		warns = append(warns, fmt.Sprintf("%d entries matched; only the newest %d are included", len(ids), limit))
		ids = ids[:limit]
	}
	out := make([]store.Entry, 0, len(ids))
	for _, id := range ids {
		if e, err := s.Store.Get(id); err == nil {
			out = append(out, *e)
		}
	}
	if len(out) == 0 {
		warns = append(warns, "no history entries matched the filter")
	}
	return out, from, to, warns, nil
}

// commonCustomer is the customer every entry shares, or "".
func commonCustomer(es []store.Entry) string {
	c := ""
	for i, e := range es {
		if i == 0 {
			c = e.Customer
		} else if e.Customer != c {
			return ""
		}
	}
	return c
}

func (s *Service) saveReport(content, format, label string, now time.Time) (string, error) {
	dir := s.ReportsDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	ext := ".md"
	if format == "html" {
		ext = ".html"
	}
	base := "report-" + store.Slug(label) + "-" + now.Format("20060102-150405")
	path := filepath.Join(dir, base+ext)
	for i := 2; ; i++ {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			break
		}
		path = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, ext))
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return "", err
	}
	return path, nil
}
