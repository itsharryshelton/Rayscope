package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfips"
)

// cfIPs shows the Cloudflare IP ranges in use: `cf ips [--refresh] [--all]`.
// It talks to Cloudflare's public, unauthenticated IP list over plain HTTPS
// (no cf CLI, no credentials).
func (c *cli) cfIPs(args []string) error {
	fs := flag.NewFlagSet("cf ips", flag.ContinueOnError)
	refresh := fs.Bool("refresh", false, "fetch the list from "+cfips.Endpoint+" now")
	all := fs.Bool("all", false, "list every range (China Network ranges are summarised otherwise)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	st, err := c.svc.CFIPs(c.ctx, *refresh)
	if c.json {
		c.emit(st)
		return nil
	}
	head := bold("Cloudflare IP ranges") + "  " + sourceLabel(st.Source)
	if st.CheckedAt != nil {
		head += dim(fmt.Sprintf("  checked %s ago", age(time.Since(*st.CheckedAt))))
	}
	if st.FetchedAt != nil && st.CheckedAt != nil && !st.FetchedAt.Equal(*st.CheckedAt) {
		head += dim(fmt.Sprintf(", list unchanged since %s", st.FetchedAt.Local().Format("2006-01-02")))
	}
	fmt.Println(head)
	if st.CacheFile != "" {
		fmt.Println(dim("cache " + st.CacheFile))
	}
	if err != nil {
		fmt.Println(yellow("! refresh failed, keeping the list in use: " + err.Error()))
	} else if st.Error != "" {
		fmt.Println(yellow("! " + st.Error))
	}
	fmt.Printf("\n%s %s\n", bold("IPv4"), dim(fmt.Sprint(len(st.IPv4))))
	fmt.Println("  " + strings.Join(st.IPv4, "  "))
	fmt.Printf("%s %s\n", bold("IPv6"), dim(fmt.Sprint(len(st.IPv6))))
	fmt.Println("  " + strings.Join(st.IPv6, "  "))
	fmt.Printf("%s %s\n", bold("China Network (JD Cloud)"), dim(fmt.Sprint(len(st.China))))
	if *all {
		fmt.Println("  " + strings.Join(st.China, "  "))
	} else if len(st.China) > 0 {
		fmt.Println(dim("  --all to list them"))
	}
	return nil
}

func sourceLabel(s string) string {
	switch s {
	case "live":
		return green("live")
	case "cache":
		return cyan("cached")
	}
	return yellow("embedded") + dim(" (built in; run 'cf ips --refresh')")
}

func age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
