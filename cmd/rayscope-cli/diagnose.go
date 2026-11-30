package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/diagnose"
)

// diagnose: one-pass explanation of Cloudflare 52x errors and an SSL/TLS
// mode prediction for a host's origin(s).
func (c *cli) diagnose(args []string) error {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	var ips multi
	fs.Var(&ips, "origin", "origin IP to probe directly (repeatable, or comma separated)")
	fs.Var(&ips, "ip", "alias for --origin")
	fromCust := fs.Bool("from-customer", false, "also take origin IPs from the active customer's pulled DNS")
	customer := fs.String("customer", "", "customer id for pulled DNS / zone settings (default: the active customer)")
	path := fs.String("path", "", "request path (default /, or the URL's path)")
	mode := fs.String("ssl-mode", "", "the zone's SSL/TLS mode: off|flexible|full|strict|origin_pull (default: the customer's pulled setting)")
	slow := fs.String("slow", "30s", "how long to wait for the origin's response when timing it (max 125s, Cloudflare's 524 limit)")
	timeout := fs.String("timeout", "10s", "TCP connect / TLS handshake timeout per origin IP")
	httpsPort := fs.Int("https-port", 443, "origin HTTPS port")
	httpPort := fs.Int("http-port", 80, "origin HTTP port")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: diagnose <host|url> [--origin 203.0.113.10 ...] [--from-customer] [--path /] [--ssl-mode strict] [--slow 30s]")
	}
	slowD, err := parseSeconds(*slow)
	if err != nil {
		return fmt.Errorf("--slow: %w", err)
	}
	toD, err := parseSeconds(*timeout)
	if err != nil {
		return fmt.Errorf("--timeout: %w", err)
	}
	if slowD > diagnose.ProxyReadTimeout {
		fmt.Fprintln(os.Stderr, dim(fmt.Sprintf("note: --slow capped at %s (Cloudflare's 524 limit)", diagnose.ProxyReadTimeout)))
	}
	spec := diagnose.Spec{Host: pos[0], Path: *path, OriginIPs: ips, FromCustomer: *fromCust, Customer: *customer, SSLMode: *mode,
		SlowMs: int(slowD / time.Millisecond), TimeoutMs: int(toD / time.Millisecond), HTTPSPort: *httpsPort, HTTPPort: *httpPort}
	if _, err := diagnose.Normalize(spec); err != nil {
		return err
	}
	run := c.svc.Diagnose(c.ctx, spec)
	if c.json {
		c.emit(run)
		return nil
	}
	if run.Result.Error != "" {
		return errors.New(run.Result.Error)
	}
	printDiagnose(run.Result, run.HistoryID)
	return nil
}

// parseSeconds accepts a Go duration ("30s", "2m") or a bare number of seconds.
func parseSeconds(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(n * float64(time.Second)), nil
	}
	return time.ParseDuration(s)
}

var levelMark = map[string]string{"bad": "✗", "warn": "!", "ok": "✓", "info": "i"}

var worksText = map[string]string{"yes": "works", "risk": "at risk", "unknown": "unknown", "no": "fails"}

func worksLevel(w string) string {
	switch w {
	case "yes":
		return "ok"
	case "risk", "unknown":
		return "warn"
	case "no":
		return "bad"
	}
	return "info"
}

// printDiagnose prints a diagnosis. Everything that came from the network
// (headers, certificates, errors) goes through stripControl.
func printDiagnose(r *diagnose.Result, historyID string) {
	sc := stripControl
	head := bold(sc(r.Host + r.Path))
	if e := r.Edge; e != nil {
		bits := []string{}
		switch {
		case e.Error != "":
			bits = append(bits, red("edge error"))
		default:
			bits = append(bits, "edge "+statusColor(e.Status))
			if e.CDN != "" {
				bits = append(bits, sc(e.CDN)+" "+sc(e.Colo))
			}
			if e.RayID != "" {
				bits = append(bits, "Ray "+sc(e.RayID))
			}
		}
		head += "  " + strings.Join(bits, dim(" · "))
	}
	fmt.Println(head)
	if r.SSLMode != "" {
		fmt.Println("  " + dim("SSL/TLS mode ") + bold(r.SSLModeLabel) + dim(" — "+sc(r.SSLModeSource)))
	} else {
		fmt.Println("  " + dim("SSL/TLS mode unknown (use --ssl-mode, or pull the customer's settings)"))
	}

	fmt.Println("\n" + bold("Verdicts"))
	for _, v := range r.Verdicts {
		code := ""
		if v.Code != "" && v.Code != "edge" && v.Code != "mode" {
			code = "[" + v.Code + "] "
		}
		fmt.Printf("  %s %s%s\n", levelColor(v.Level, levelMark[v.Level]), levelColor(v.Level, code), sc(v.Title))
		if v.Detail != "" {
			fmt.Println("      " + sc(v.Detail))
		}
		if len(v.Modes) > 0 && v.Code != "mode" && len(v.Modes) < 5 {
			fmt.Println("      " + dim("modes: "+strings.Join(v.Modes, ", ")))
		}
		for _, ev := range v.Evidence {
			fmt.Println("      " + dim("· "+sc(ev)))
		}
		if v.Fix != "" {
			fmt.Println("      " + cyan("fix: ") + sc(v.Fix))
		}
	}

	fmt.Println("\n" + bold("SSL/TLS modes"))
	for _, m := range r.Modes {
		cur := "  "
		if m.Current {
			cur = bold("▶ ")
		}
		w := worksText[m.Works]
		if m.Code != "" && m.Works != "yes" {
			w += " " + m.Code
		}
		fmt.Printf("  %s%s %s %s\n", cur, pad(m.Label, 30), padANSI(levelColor(worksLevel(m.Works), w), len(w), 13), dim(sc(m.Reason)))
	}

	c := r.Compact(historyID)
	if len(c.Origins) > 0 {
		fmt.Println("\n" + bold("Origins"))
	}
	for _, o := range c.Origins {
		src := ""
		if o.Source != "" {
			src = dim("  (" + sc(o.Source) + ")")
		}
		fmt.Printf("  %s%s\n", bold(o.IP), src)
		for _, kv := range [][2]string{{"Note", o.Note}, {"TCP", o.TCP}, {"TLS", o.TLS}, {"Cert", o.Cert}, {"HTTP", o.HTTP}, {"HTTPS", o.HTTPS}} {
			if kv[1] != "" {
				fmt.Printf("    %s %s\n", dim(pad(kv[0], 6)), sc(kv[1]))
			}
		}
	}
	if len(r.Notes) > 0 {
		fmt.Println()
		for _, n := range r.Notes {
			fmt.Println(dim("note: " + sc(n)))
		}
	}
	if historyID != "" {
		fmt.Println(dim("\nhistory " + historyID))
	}
}
