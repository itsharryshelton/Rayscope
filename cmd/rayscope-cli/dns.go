package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// dnsTakeover: rayscope-cli dns takeover [host ...] [--from-customer] ...
func (c *cli) dnsTakeover(args []string) error {
	fs := flag.NewFlagSet("dns takeover", flag.ContinueOnError)
	var req service.TakeoverRequest
	fs.BoolVar(&req.FromCustomer, "from-customer", false, "check every CNAME in the active customer's pulled Cloudflare DNS (default when no hosts are given)")
	fs.StringVar(&req.Customer, "customer", "", "customer id whose pulled DNS to check instead of the active one")
	var zones multi
	fs.Var(&zones, "zone", "limit the customer's records to this zone (repeatable)")
	fs.BoolVar(&req.All, "all", false, "resolve every CNAME target, not just takeover-prone platforms (DNS only)")
	fs.BoolVar(&req.NoHTTP, "no-http", false, "DNS only: no GET to live candidate hosts")
	verbose := fs.Bool("v", false, "also list live (healthy) CNAMEs")
	list := fs.Bool("services", false, "list the takeover-prone platforms checked and exit")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *list {
		if c.json {
			c.emit(probe.TakeoverServices)
			return nil
		}
		for _, s := range probe.TakeoverServices {
			fmt.Printf("%-22s %-10s %s\n", bold(s.Name), s.Claim, strings.Join(s.Suffixes, " "))
		}
		return nil
	}
	req.Names = pos
	req.Zones = zones
	run, err := c.svc.DNSTakeover(c.ctx, req)
	if err != nil {
		return err
	}
	if c.json {
		c.emit(run)
	} else {
		printTakeover(run, *verbose)
	}
	if run.Result.Error != "" {
		return errors.New(run.Result.Error)
	}
	return nil
}

func levelTag(l string) string {
	t := map[string]string{"ok": "OK", "info": "INFO", "warn": "WARN", "bad": "BAD"}[l]
	if t == "" {
		t = strings.ToUpper(l)
	}
	return levelColor(l, pad(t, 4))
}

// printDNSChecks prints the Cloudflare checks of a DNS result, with the
// evidence of the ones that found a problem (--json has all of it).
func printDNSChecks(zone string, cs []probe.DNSCheck) {
	if len(cs) == 0 {
		return
	}
	head := bold("Cloudflare checks")
	if zone != "" {
		head += dim(" · zone " + zone)
	}
	fmt.Println("\n" + head)
	for _, ch := range cs {
		fmt.Printf("  %s  %s\n", levelTag(ch.Level), ch.Title)
		if ch.Detail != "" {
			fmt.Println("        " + dim(ch.Detail))
		}
		if ch.Fix != "" {
			fmt.Println("        " + cyan("fix: ") + ch.Fix)
		}
		if ch.Level == "bad" || ch.Level == "warn" {
			for _, e := range ch.Evidence {
				fmt.Println("        " + dim("· "+e))
			}
		}
	}
}

func printTakeover(run *service.TakeoverRun, verbose bool) {
	r := run.Result
	fmt.Printf("%s  %s\n", bold("Takeover check"), dim(fmt.Sprintf("%d checked · %d candidate · %d possible · %d dangling · %d HTTP GET(s) · %.0fms",
		r.Counts.Checked, r.Counts.Candidates, r.Counts.Possible, r.Counts.Dangling, r.Counts.HTTPGets, r.DurationMs)))
	printFlags(r.Flags)
	hidden := 0
	for _, f := range r.Findings {
		if f.Level == "ok" && !verbose {
			hidden++
			continue
		}
		var tags []string
		if f.Service != "" {
			tags = append(tags, f.Service)
		}
		if f.Proxied {
			tags = append(tags, orange("proxied"))
		}
		if f.Zone != "" {
			tags = append(tags, "zone "+f.Zone)
		}
		target := f.Target
		if target != "" {
			target = " → " + target
		}
		fmt.Printf("  %s  %s%s  %s\n", levelTag(f.Level), bold(f.Name), target, dim(strings.Join(tags, " · ")))
		var bits []string
		if f.DNS != "" {
			bits = append(bits, "DNS "+f.DNS)
		}
		if len(f.TargetIPs) > 0 {
			bits = append(bits, strings.Join(f.TargetIPs, ", "))
		}
		if f.HTTPStatus != 0 {
			bits = append(bits, fmt.Sprintf("GET %s → %d", f.HTTPURL, f.HTTPStatus))
		} else if f.HTTPError != "" {
			bits = append(bits, "GET "+f.HTTPURL+": "+f.HTTPError)
		}
		if len(bits) > 0 {
			fmt.Println("        " + dim(strings.Join(bits, " · ")))
		}
		fmt.Println("        " + f.Detail)
		if f.Fix != "" {
			fmt.Println("        " + cyan("fix: ") + f.Fix)
		}
	}
	if hidden > 0 {
		fmt.Println(dim(fmt.Sprintf("  %d healthy CNAME(s) not shown (-v to list)", hidden)))
	}
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}
