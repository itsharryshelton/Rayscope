package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/suite"
	"github.com/itsharryshelton/rayscope/internal/view"
)

// MinWatchInterval is the shortest gap between watched suite runs.
const MinWatchInterval = 30 * time.Second

// runSuiteArg runs a saved suite by id, or a suite file (*.json) without
// saving it.
func (c *cli) runSuiteArg(arg string) (*service.SuiteRun, error) {
	if strings.HasSuffix(strings.ToLower(arg), ".json") {
		b, err := os.ReadFile(arg)
		if err != nil {
			return nil, err
		}
		var su suite.Suite
		if err := json.Unmarshal(b, &su); err != nil {
			return nil, err
		}
		return c.svc.RunSuiteValue(c.ctx, su), nil
	}
	return c.svc.RunSuite(c.ctx, arg)
}

// suiteRun: suite run <id|file.json> [--junit out.xml]. Exit 3 on failures.
func (c *cli) suiteRun(args []string) error {
	fs := flag.NewFlagSet("suite run", flag.ContinueOnError)
	junit := fs.String("junit", "", "also write the result as JUnit XML to this file (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: suite run <id|file.json> [--junit out.xml]")
	}
	run, err := c.runSuiteArg(pos[0])
	if err != nil {
		return err
	}
	if *junit != "" {
		if err := writeJUnit(*junit, run.Result); err != nil {
			return err
		}
	}
	if c.json {
		c.emit(view.SuiteRunOf(run.HistoryID, run.Result))
	} else {
		printSuiteRun(run)
		if *junit != "" {
			fmt.Println(dim("junit: " + *junit))
		}
	}
	if run.Result.Failed > 0 {
		os.Exit(3)
	}
	return nil
}

func writeJUnit(path string, r *suite.Run) error {
	b, err := suite.JUnit(r)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// watchLine is one --json line per watched run.
type watchLine struct {
	Time        time.Time `json:"time"`
	Run         int       `json:"run"`
	HistoryID   string    `json:"historyId,omitempty"`
	Pass        bool      `json:"pass"`
	Passed      int       `json:"passed"`
	Failed      int       `json:"failed"`
	Skipped     int       `json:"skipped"`
	DurationMs  float64   `json:"durationMs"`
	FailedTests []string  `json:"failedTests,omitempty"`
}

// suiteWatch: suite watch <id|file.json> --every 5m [--until-fail] [--junit f].
// Runs the suite on an interval, one line per run, each recorded in history.
// Ctrl+C stops cleanly; --until-fail exits 3 at the first failing run.
func (c *cli) suiteWatch(args []string) error {
	fs := flag.NewFlagSet("suite watch", flag.ContinueOnError)
	every := fs.Duration("every", 5*time.Minute, "time between runs, e.g. 30s, 5m, 1h (minimum 30s)")
	untilFail := fs.Bool("until-fail", false, "stop at the first failing run (exit code 3)")
	junit := fs.String("junit", "", "rewrite this JUnit XML file after every run")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: suite watch <id|file.json> --every 5m [--until-fail] [--junit out.xml]")
	}
	if *every < MinWatchInterval {
		return fmt.Errorf("--every must be at least %s", MinWatchInterval)
	}
	id := pos[0]
	if !strings.HasSuffix(strings.ToLower(id), ".json") {
		if _, err := c.svc.Store.GetSuite(id); err != nil {
			return err
		}
	}
	if !c.json {
		fmt.Fprintln(os.Stderr, dim(fmt.Sprintf("watching suite %s every %s — Ctrl+C to stop", id, *every)))
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	runs, failedRuns := 0, 0
	for {
		run, err := c.runSuiteArg(id)
		if c.ctx.Err() != nil {
			// Interrupted mid-run: the run is incomplete, don't keep it.
			if run != nil && run.HistoryID != "" {
				_ = c.svc.Store.Delete(run.HistoryID)
			}
			break
		}
		if err != nil {
			return err
		}
		runs++
		r := run.Result
		line := watchLine{Time: r.StartedAt, Run: runs, HistoryID: run.HistoryID, Pass: r.Failed == 0, Passed: r.Passed, Failed: r.Failed, Skipped: r.Skipped, DurationMs: r.DurationMs}
		for _, t := range r.Results {
			if !t.Pass && !t.Skipped {
				line.FailedTests = append(line.FailedTests, t.Name)
			}
		}
		if r.Failed > 0 {
			failedRuns++
		}
		if *junit != "" {
			if err := writeJUnit(*junit, r); err != nil {
				return err
			}
		}
		if c.json {
			_ = enc.Encode(line)
		} else {
			fmt.Println(formatWatchLine(line, r))
		}
		if r.Failed > 0 && *untilFail {
			os.Exit(3)
		}
		select {
		case <-c.ctx.Done():
		case <-time.After(*every):
		}
		if c.ctx.Err() != nil {
			break
		}
	}
	if !c.json {
		fmt.Fprintln(os.Stderr, dim(fmt.Sprintf("stopped after %d run(s), %d with failures", runs, failedRuns)))
	}
	return nil
}

func formatWatchLine(l watchLine, r *suite.Run) string {
	ts := l.Time.Local().Format("2006-01-02 15:04:05")
	counts := fmt.Sprintf("%d passed · %d failed · %d skipped · %.0fms", l.Passed, l.Failed, l.Skipped, l.DurationMs)
	if l.Pass {
		return fmt.Sprintf("%s  %s  %s  %s", ts, green("PASS"), counts, dim(l.HistoryID))
	}
	var fails []string
	for _, t := range r.Results {
		if t.Pass || t.Skipped {
			continue
		}
		f := t.Name
		for _, ch := range t.Checks {
			if !ch.Pass {
				f += " (" + ch.Desc
				if ch.Actual != "" {
					f += ", got " + ch.Actual
				}
				f += ")"
				break
			}
		}
		fails = append(fails, f)
	}
	return fmt.Sprintf("%s  %s  %s  %s  %s", ts, red("FAIL"), counts, strings.Join(fails, "; "), dim(l.HistoryID))
}
