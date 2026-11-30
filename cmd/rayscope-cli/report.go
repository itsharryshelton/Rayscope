package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/itsharryshelton/rayscope/internal/report"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// report builds a customer-facing report from history.
func (c *cli) report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	var spec service.ReportSpec
	fs.StringVar(&spec.Customer, "customer", "", "customer id: only that customer's runs, and its name on the report")
	fs.StringVar(&spec.Since, "since", "", "start of the period: 7d, 24h, 90m, 2026-11-01 or RFC 3339 (default 7d without --ids)")
	fs.StringVar(&spec.Until, "until", "", "end of the period (default now)")
	ids := fs.String("ids", "", "comma-separated history ids (instead of the customer/time filter)")
	fs.StringVar(&spec.Title, "title", "", "report title")
	fs.StringVar(&spec.Format, "format", "md", "md or html")
	fs.IntVar(&spec.Limit, "limit", 0, fmt.Sprintf("most entries to include (max %d)", service.MaxReportEntries))
	out := fs.String("o", "", "write the report to this file (default: stdout)")
	fs.BoolVar(&spec.Save, "save", false, "also save it in the data directory's reports folder and record it in history")
	noRedact := fs.Bool("no-redact", false, "keep origin IPs (default: every non-Cloudflare IP becomes origin-1, origin-2…)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	spec.IDs = splitList(*ids)
	if *noRedact {
		spec.RedactOriginIPs = ptr(false)
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if *out != "" && !explicit["format"] && report.NormaliseFormat(filepath.Ext(*out)) == "html" {
		spec.Format = "html" // -o report.html implies --format html
	}
	run, err := c.svc.BuildReport(spec)
	if err != nil {
		return err
	}
	r := run.Result
	if *out != "" {
		if err := os.WriteFile(*out, []byte(r.Content), 0o644); err != nil {
			return err
		}
	}
	if c.json {
		if *out != "" {
			r.Content = "" // already written; keep the JSON small
		}
		c.emit(map[string]any{"historyId": run.HistoryID, "report": r, "file": *out})
		return nil
	}
	for _, w := range r.Warnings {
		fmt.Fprintln(os.Stderr, yellow("! "+w))
	}
	if *out == "" && !spec.Save {
		fmt.Print(r.Content)
		return nil
	}
	if *out == "" {
		fmt.Print(r.Content)
	}
	info := fmt.Sprintf("%d entries · %d Ray IDs", r.Entries, r.RayIDs)
	if r.Redacted {
		info += fmt.Sprintf(" · %d origin IP(s) redacted", r.RedactedIPs)
	}
	if *out != "" {
		fmt.Fprintln(os.Stderr, green("wrote "+*out), dim(info))
	}
	if r.Path != "" {
		fmt.Fprintln(os.Stderr, green("saved "+r.Path), dim(info))
	}
	return nil
}
