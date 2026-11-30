package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// customerID picks the customer from the first positional, else the active one.
func (c *cli) customerID(pos []string, usage string) (string, error) {
	id := c.svc.Store.ActiveCustomer()
	if len(pos) > 0 {
		id = pos[0]
	}
	if id == "" {
		return "", errors.New(usage)
	}
	return id, nil
}

// customerAudit: customer audit [id]
func (c *cli) customerAudit(args []string) error {
	fs := flag.NewFlagSet("customer audit", flag.ContinueOnError)
	all := fs.Bool("all", false, "also print info findings in full")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, err := c.customerID(pos, "usage: customer audit <id> (or set an active customer)")
	if err != nil {
		return err
	}
	run, err := c.svc.CFAudit(id)
	if err != nil {
		return err
	}
	if c.json {
		c.emit(run)
		return nil
	}
	printAudit(run.Result, *all)
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

func printAudit(r *service.AuditResult, all bool) {
	kind := "full pull"
	if !r.Full {
		kind = "quick pull"
	}
	fmt.Printf("%s  %s  %s\n", bold("Config audit · "+r.CustomerName), dim(fmt.Sprintf("%d zones · %s %s", r.Zones, kind, r.PulledAt.Local().Format("2006-01-02 15:04"))),
		strings.Join([]string{red(fmt.Sprintf("%d bad", r.Counts["bad"])), yellow(fmt.Sprintf("%d warn", r.Counts["warn"])), blue(fmt.Sprintf("%d info", r.Counts["info"]))}, " · "))
	sev := ""
	for _, f := range r.Findings {
		if f.Severity != sev {
			sev = f.Severity
			fmt.Println()
		}
		where := []string{firstNonEmpty(f.Zone, "account")}
		if f.Host != "" && f.Host != f.Zone {
			where = append(where, f.Host)
		}
		fmt.Printf("  %s %s  %s\n", levelColor(f.Severity, fmt.Sprintf("%-4s", strings.ToUpper(f.Severity))), bold(f.Title), dim(strings.Join(where, " · ")))
		if f.Severity == "info" && !all {
			continue
		}
		if f.Detail != "" {
			fmt.Println("       " + f.Detail)
		}
		if f.Fix != "" {
			fmt.Println("       " + green("fix: ") + f.Fix)
		}
		if f.DocsURL != "" {
			fmt.Println("       " + dim(f.DocsURL))
		}
	}
	if len(r.Findings) == 0 {
		fmt.Println(green("\nno findings"))
	}
}

// customerDiff: customer diff [id] [--against <version>] [--versions]
func (c *cli) customerDiff(args []string) error {
	fs := flag.NewFlagSet("customer diff", flag.ContinueOnError)
	against := fs.String("against", "", "archived snapshot to compare with (from --versions); default the previous pull")
	list := fs.Bool("versions", false, "list the archived snapshots instead")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, err := c.customerID(pos, "usage: customer diff <id> [--against <version>] (or set an active customer)")
	if err != nil {
		return err
	}
	if *list {
		vs, err := c.svc.CFSnapshotVersions(id)
		if err != nil {
			return err
		}
		if c.json {
			c.emit(vs)
			return nil
		}
		if len(vs) == 0 {
			fmt.Println(dim("no previous pulls kept yet"))
		}
		for _, v := range vs {
			fmt.Printf("  %s  %s\n", v.Name, dim(v.SavedAt.Local().Format("2006-01-02 15:04:05")))
		}
		return nil
	}
	run, err := c.svc.CFDiff(id, *against, true)
	if err != nil {
		return err
	}
	if c.json {
		c.emit(run)
		return nil
	}
	r := run.Result
	if r.Diff == nil {
		fmt.Println(r.Note)
		return nil
	}
	fmt.Printf("%s  %s\n", bold("Changes · "+r.CustomerName), dim(r.Diff.From.Local().Format("2006-01-02 15:04")+" → "+r.Diff.To.Local().Format("2006-01-02 15:04")))
	printDiff(r.Diff)
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

func printDiff(d *cfcli.SnapshotDiff) {
	fmt.Println("  " + d.Summary())
	zone := "\x00"
	for _, ch := range d.Changes {
		if ch.Zone != zone {
			zone = ch.Zone
			fmt.Println(bold("\n" + firstNonEmpty(zone, "Account")))
		}
		sign := map[string]string{"added": green("+"), "removed": red("-"), "changed": yellow("~")}[ch.Op]
		item := ch.Kind + " " + ch.Item
		if ch.Level == "warn" {
			item = yellow(item)
		}
		switch ch.Op {
		case "added":
			fmt.Printf("  %s %s  %s\n", sign, item, dim(ch.After))
		case "removed":
			fmt.Printf("  %s %s  %s\n", sign, item, dim(ch.Before))
		default:
			fmt.Printf("  %s %s  %s → %s\n", sign, item, dim(ch.Before), ch.After)
		}
	}
	for _, n := range d.NotCompared {
		fmt.Println(dim("  not compared: " + n))
	}
	if d.Truncated {
		fmt.Println(yellow("  (list truncated)"))
	}
}
