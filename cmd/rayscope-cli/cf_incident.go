package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// Cloudflare incident commands: cf ray (one or many Ray IDs), cf changes
// (account audit log) and cf trace-request (request-tracer simulation).

func (c *cli) cfCustomer(id string) (string, error) {
	if id == "" {
		id = c.svc.Store.ActiveCustomer()
	}
	if id == "" {
		return "", errors.New("set an active customer or pass --customer <id>")
	}
	return id, nil
}

// parseSpan reads a duration such as 24h, 90m or 7d; "off", "none" and "0" are 0.
func parseSpan(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "0", "off", "none", "no":
		return 0, nil
	}
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(d, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q (use e.g. 24h, 90m or 7d)", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q (use e.g. 24h, 90m or 7d)", s)
	}
	return d, nil
}

func ceilHours(d time.Duration) int { return int(math.Ceil(d.Hours())) }

func (c *cli) cfRay(args []string) error {
	fs := flag.NewFlagSet("cf ray", flag.ContinueOnError)
	cust := fs.String("customer", "", "customer id (default: the active customer)")
	zone := fs.String("zone", "", "zone name, id or a hostname in it (default: the customer's only zone, or every zone when it has an account id)")
	hours := fs.Int("hours", 168, "how far back to search analytics, in hours (max 720)")
	wait := fs.Int("wait", 0, "seconds to keep retrying while the ray isn't in analytics yet (it trails live traffic by ~30-90s); e.g. 120")
	file := fs.String("file", "", "read Ray IDs from a file (one per line or comma-separated; - for stdin) and look them all up")
	simulate := fs.Bool("simulate", false, "when no log names the rule, replay the request through Cloudflare's request tracer (against the CURRENT config)")
	changes := fs.String("changes", "24h", "account audit log window before the request time (e.g. 6h, 3d; off to skip)")
	changesAfter := fs.String("changes-after", "1h", "audit log window after the request time")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	inputs := pos
	if *file != "" {
		var b []byte
		if *file == "-" {
			b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		} else {
			b, err = os.ReadFile(*file)
		}
		if err != nil {
			return err
		}
		inputs = append(inputs, string(b))
	}
	if len(inputs) == 0 {
		return errors.New("usage: cf ray <ray-id> [<ray-id> ...] [--file rays.txt] [--zone example.com] [--customer id] [--hours 168] [--wait 120] [--simulate] [--changes 24h]")
	}
	id, err := c.cfCustomer(*cust)
	if err != nil {
		return err
	}
	opts := service.RayOptions{Zone: *zone, Hours: *hours, Simulate: *simulate}
	before, err := parseSpan(*changes)
	if err != nil {
		return err
	}
	after, err := parseSpan(*changesAfter)
	if err != nil {
		return err
	}
	opts.ChangesBeforeHours, opts.ChangesAfterHours = ceilHours(before), ceilHours(after)
	if before == 0 {
		opts.ChangesBeforeHours = -1
	}

	valid, _ := cfcli.ParseRayList(strings.Join(inputs, "\n"))
	if len(valid) > 1 || *file != "" {
		if !c.json {
			if *wait > 0 {
				fmt.Println(dim("--wait applies to a single Ray ID; a batch looks each one up once"))
			}
			if *simulate {
				fmt.Println(dim("--simulate applies to a single Ray ID; run cf trace-request for a batch's URL"))
			}
		}
		run, err := c.svc.CFRayBatch(c.ctx, id, opts, inputs)
		if err != nil {
			return err
		}
		if c.json {
			c.emit(run)
			return nil
		}
		printRayBatch(run)
		return nil
	}
	opts.RayID = strings.Join(inputs, " ")
	if len(valid) == 1 {
		opts.RayID = valid[0]
	}
	if *wait > 0 && !c.json {
		fmt.Println(dim(fmt.Sprintf("retrying every %s for up to %ds while the ray isn't in analytics yet…", service.RayRetryEvery, *wait)))
	}
	run, err := c.svc.CFRayWaitWith(c.ctx, id, opts, time.Duration(*wait)*time.Second)
	if err != nil {
		return err
	}
	if c.json {
		c.emit(run)
		return nil
	}
	printRay(run.Result)
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

func (c *cli) cfChanges(args []string) error {
	fs := flag.NewFlagSet("cf changes", flag.ContinueOnError)
	cust := fs.String("customer", "", "customer id (default: the active customer)")
	zone := fs.String("zone", "", "zone name, id or a hostname in it (default: the whole account)")
	since := fs.String("since", "24h", "how far back to look, e.g. 6h, 24h, 7d (max 90d)")
	limit := fs.Int("limit", 200, "most entries to show (max 500)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	z := *zone
	if z == "" && len(pos) == 1 {
		z = pos[0]
	} else if len(pos) > 0 {
		return errors.New("usage: cf changes [--zone example.com] [--since 24h] [--customer id] [--limit 200]")
	}
	d, err := parseSpan(*since)
	if err != nil {
		return err
	}
	id, err := c.cfCustomer(*cust)
	if err != nil {
		return err
	}
	run, err := c.svc.CFChanges(c.ctx, id, z, d, *limit)
	if err != nil {
		return err
	}
	if c.json {
		c.emit(run)
		return nil
	}
	printChanges(termClean(run.Result), "")
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

func (c *cli) cfTraceRequest(args []string) error {
	fs := flag.NewFlagSet("cf trace-request", flag.ContinueOnError)
	cust := fs.String("customer", "", "customer id (default: the active customer)")
	method := fs.String("method", "GET", "HTTP method: "+strings.Join(cfcli.TraceMethods, ", "))
	fs.StringVar(method, "X", "GET", "HTTP method (same as --method)")
	var headers multi
	fs.Var(&headers, "H", "header 'Name: value' (repeatable; allowed: "+strings.Join(cfcli.TraceHeaderAllow, ", ")+")")
	ua := fs.String("A", "", "User-Agent preset key (see 'presets') or a raw User-Agent")
	country := fs.String("country", "", "visitor country, 2-letter ISO code (e.g. GB)")
	bot := fs.Int("bot-score", 0, "bot score 1-99 to simulate (1 = automated)")
	protocol := fs.String("protocol", "", "HTTP/1.0, HTTP/1.1 (default), HTTP/2 or HTTP/3")
	skip := fs.Bool("skip-challenge", false, "evaluate as if challenges were passed")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: cf trace-request <url> [--method GET] [-H 'Name: value'] [-A chrome] [--country GB] [--bot-score n] [--protocol HTTP/2] [--skip-challenge]")
	}
	id, err := c.cfCustomer(*cust)
	if err != nil {
		return err
	}
	req := cfcli.TraceRequest{URL: pos[0], Method: *method, Protocol: *protocol, Country: *country, BotScore: *bot, SkipChallenge: *skip}
	for _, h := range headers {
		n, v, ok := strings.Cut(h, ":")
		if !ok {
			return fmt.Errorf("header %q must be 'Name: value'", h)
		}
		req.Headers = append(req.Headers, cfcli.TraceHeader{Name: strings.TrimSpace(n), Value: strings.TrimSpace(v)})
	}
	if *ua != "" {
		req.Headers = append(req.Headers, cfcli.TraceHeader{Name: "user-agent", Value: probe.FindUAPreset(*ua).UserAgent})
	}
	run, err := c.svc.CFRequestTrace(c.ctx, id, req)
	if err != nil {
		return err
	}
	if c.json {
		c.emit(run)
		return nil
	}
	printTraceResult(termClean(run.Result))
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

// termClean returns a copy of v with control characters removed from every
// string (account and log data can carry escape sequences).
func termClean[T any](v *T) *T {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var x any
	if json.Unmarshal(b, &x) != nil {
		return v
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			return stripControl(t)
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		case map[string]any:
			for k, val := range t {
				t[k] = walk(val)
			}
		}
		return x
	}
	if b, err = json.Marshal(walk(x)); err != nil {
		return v
	}
	var out T
	if json.Unmarshal(b, &out) != nil {
		return v
	}
	return &out
}

func shortTime(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02 15:04:05")
	}
	return s
}

// printChanges prints an audit log read under a heading (default: "Changes ·
// zone" and the window).
func printChanges(r *cfcli.ChangesResult, heading string) {
	if r == nil {
		return
	}
	win := ts(r.Since) + " → " + ts(r.Until)
	if r.API != "" {
		win += " · audit log " + r.API
	}
	if heading == "" {
		heading = bold("Changes · "+firstNonBlank(r.Zone, r.ZoneID, "whole account")) + "  " + dim(win)
	} else {
		heading = dim(heading + " (" + win + ")")
	}
	fmt.Println(heading)
	if src := r.Source; src != nil && src.Status != "found" {
		fmt.Println("  " + levelColor(map[string]string{"not_found": "info", "unavailable": "warn", "skipped": "warn"}[src.Status], src.Status) + " " + src.Detail)
		if src.Hint != "" && src.Status != "not_found" {
			fmt.Println("  " + dim(src.Hint))
		}
	}
	if r.Source == nil && r.Error != "" {
		fmt.Println("  " + yellow(r.Error))
	}
	for _, e := range r.Entries {
		who := firstNonBlank(e.ActorEmail, e.TokenName, e.ActorType)
		if e.ActorContext != "" {
			who += dim(" (" + e.ActorContext + ")")
		} else if e.Interface != "" {
			who += dim(" (" + e.Interface + ")")
		}
		what := strings.TrimSpace(e.Action + " " + firstNonBlank(e.ResourceType, e.Product))
		tag := dim("[" + e.Area + "]")
		if e.Security {
			tag = yellow("[security]")
		}
		res := ""
		if e.Result != "" && e.Result != "success" {
			res = red(" " + e.Result)
		}
		zone := ""
		if e.Zone != "" && !strings.EqualFold(e.Zone, r.Zone) {
			zone = dim(" · " + e.Zone)
		}
		fmt.Printf("  %s  %s  %s %s%s%s\n", dim(shortTime(e.Time)), who, bold(what), tag, res, zone)
		if detail := strings.Join(nonBlank(e.Description, e.Change), " · "); detail != "" {
			fmt.Println("      " + detail)
		}
	}
	if r.Truncated {
		fmt.Println("  " + dim(fmt.Sprintf("… only the newest %d are shown", len(r.Entries))))
	}
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// printRayIncident prints a Ray lookup's simulation and recent changes
// (called from printRay, whose input is already terminal-safe).
func printRayIncident(r *cfcli.RayResult) {
	if sim := r.Simulation; sim != nil {
		fmt.Println(dim("\nsimulation (request tracer, CURRENT config)"))
		if sim.Error != "" {
			fmt.Println("  " + yellow(sim.Error))
		} else {
			fmt.Println("  " + levelColor(sim.Level, bold(sim.Title)))
			printTraceMatches(sim, "  ")
			if len(sim.Confirms) > 0 {
				fmt.Println("  " + cyan("confirms candidate "+strings.Join(sim.Confirms, ", ")))
			}
		}
	}
	if ch := r.Changes; ch != nil {
		title := "\nrecent changes, account audit log"
		if ch.Around != "" {
			title += " around the request"
		}
		printChanges(ch, title)
		if len(ch.Entries) == 0 && ch.Error == "" {
			fmt.Println("  " + dim("none in this window"))
		}
	}
}

func printTraceMatches(r *cfcli.TraceResult, indent string) {
	for _, m := range r.Matched {
		name := firstNonBlank(m.Description, m.Name, m.RuleID, m.StepName)
		fmt.Printf("%s%s %s %s\n", indent, levelColor(eventLevel(m.Action), firstNonBlank(m.Action, "match")), bold(name), dim(cfcli.TracePhaseName(m.Phase)))
		if m.Expression != "" {
			fmt.Println(indent + "    " + m.Expression)
		}
	}
}

func printTraceResult(r *cfcli.TraceResult) {
	q := r.Request
	head := bold("Simulate " + strings.TrimSpace(q.Method+" "+q.URL))
	if r.Zone != "" {
		head += dim(" · zone " + r.Zone)
	}
	fmt.Println(head)
	var ctx []string
	for _, h := range q.Headers {
		ctx = append(ctx, h.Name+": "+h.Value)
	}
	if q.Country != "" {
		ctx = append(ctx, "country "+q.Country)
	}
	if q.BotScore != 0 {
		ctx = append(ctx, fmt.Sprintf("bot score %d", q.BotScore))
	}
	if q.SkipChallenge {
		ctx = append(ctx, "challenges skipped")
	}
	if q.Protocol != "" {
		ctx = append(ctx, q.Protocol)
	}
	if len(ctx) > 0 {
		fmt.Println(dim("  " + strings.Join(ctx, " · ")))
	}
	if r.Error != "" {
		fmt.Println("\n  " + red(r.Title) + "\n  " + r.Error)
		if r.Source != nil && r.Source.Hint != "" {
			fmt.Println("  " + dim(r.Source.Hint))
		}
		return
	}
	fmt.Println("\n  " + levelColor(r.Level, bold(r.Title)))
	if len(r.Matched) > 0 {
		fmt.Println(dim("\nmatched rules"))
		printTraceMatches(r, "  ")
	}
	var phases []string
	for _, s := range r.Steps {
		p := firstNonBlank(s.StepName, s.Name, s.Type)
		if s.Matched {
			p = cyan(p)
		}
		phases = append(phases, p)
	}
	if len(phases) > 0 {
		fmt.Println(dim("\nphases traced: ") + strings.Join(phases, dim(", ")))
	}
	fmt.Println(dim("\n" + r.Note))
}

func printRayBatch(run *service.RayBatchRun) {
	b := termClean(run.Result)
	head := bold(fmt.Sprintf("Ray batch · %d rays", len(b.Rows)))
	if b.Zone != "" {
		head += dim(" · zone " + b.Zone)
	}
	fmt.Println(head)
	fmt.Println(dim(fmt.Sprintf("  %-22s %-4s %-19s %-44s %-7s %-18s %s", "RAY", "COLO", "TIME", "REQUEST", "STATUS", "VERDICT", "RULE")))
	for _, r := range b.Rows {
		req := strings.TrimSpace(r.Method + " " + r.Host + r.Path)
		st, stLen := dim("—"), 1
		if r.EdgeStatus != 0 {
			st, stLen = statusColor(r.EdgeStatus), len(strconv.Itoa(r.EdgeStatus))
		}
		verdict := firstNonBlank(strings.ReplaceAll(r.Outcome, "_", " "), "error")
		rule := r.Rule
		switch r.RuleSource {
		case "likely":
			rule += dim(" (likely)")
		case "candidates":
			rule = dim(rule)
		}
		if r.Error != "" {
			rule = dim(r.Error)
		}
		fmt.Printf("  %-22s %-4s %-19s %s %s %s %s\n", firstNonBlank(r.RayID, r.Input), r.Colo, shortTime(r.Time),
			pad(req, 44), padANSI(st, stLen, 7), padANSI(levelColor(r.Level, verdict), len(verdict), 18), rule)
	}
	for _, x := range b.Invalid {
		fmt.Println("  " + yellow("not a Ray ID: "+x))
	}
	fmt.Println("\n" + b.Summary())
	if run.HistoryID != "" {
		fmt.Println(dim("history " + run.HistoryID + " (each ray has its own entry too)"))
	}
}
