package service

import (
	"fmt"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/har"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// HARRun is an imported HAR plus its history id.
type HARRun struct {
	HistoryID string      `json:"historyId,omitempty"`
	Result    *har.Result `json:"result"`
}

// ImportHAR parses a browser HAR export, sanitises it (credentials, cookies,
// request and response bodies never reach storage), analyses every entry and
// records it as a "har" history entry. name is a display name, usually the
// file name.
func (s *Service) ImportHAR(data []byte, name string) (*HARRun, error) {
	return s.ImportHARWith(data, name, har.Options{})
}

// ImportHARWith is ImportHAR with analysis options.
func (s *Service) ImportHARWith(data []byte, name string, opt har.Options) (*HARRun, error) {
	res, err := har.Parse(data, name, opt)
	if err != nil {
		return nil, err
	}
	e := store.Entry{Kind: "har", Title: "HAR " + res.Name, Target: res.PrimaryHost(), CreatedAt: res.ImportedAt,
		Status: harStatus(res), Summary: harSummary(res)}
	return &HARRun{HistoryID: s.save(e, res), Result: res}, nil
}

func harStatus(r *har.Result) string {
	s := r.Summary
	switch {
	case len(s.Blocked) > 0 || len(s.OriginErrors) > 0:
		return "bad"
	case len(s.Errors) > 0 || len(s.Slow) > 0 || r.Truncated:
		return "warn"
	}
	return "ok"
}

func harSummary(r *har.Result) string {
	s := r.Summary
	parts := []string{fmt.Sprintf("%d requests", s.Requests), fmt.Sprintf("%d hosts", len(s.Hosts))}
	if n := len(s.Blocked); n > 0 {
		p := fmt.Sprintf("%d blocked", n)
		if s.Challenged > 0 {
			p += fmt.Sprintf(" (%d challenged)", s.Challenged)
		}
		parts = append(parts, p)
	}
	if n := len(s.OriginErrors); n > 0 {
		parts = append(parts, fmt.Sprintf("%d origin 52x", n))
	}
	if n := len(s.Errors); n > 0 {
		parts = append(parts, fmt.Sprintf("%d failed/5xx", n))
	}
	if n := len(s.Slow); n > 0 {
		parts = append(parts, fmt.Sprintf("%d slow", n))
	}
	if n := len(s.Rays); n > 0 {
		parts = append(parts, fmt.Sprintf("%d Ray IDs", n))
	}
	if r.Truncated {
		parts = append(parts, fmt.Sprintf("first %d of %d", len(r.Entries), r.TotalInFile))
	}
	return strings.Join(parts, " · ")
}
