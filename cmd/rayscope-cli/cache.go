package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/view"
)

// cache: rayscope-cli cache <url> [-n 3] [--resolve ip] [--bust]
func (c *cli) cache(args []string) error {
	fs := flag.NewFlagSet("cache", flag.ContinueOnError)
	var spec probe.CacheSpec
	var headers multi
	var ua string
	fs.IntVar(&spec.Tries, "n", 3, "times to send the request (max 10)")
	fs.IntVar(&spec.DelayMs, "delay", 500, "pause between tries in ms (max 5000)")
	fs.StringVar(&spec.ResolveIP, "resolve", "", "connect to this IP (pin an edge IP)")
	fs.BoolVar(&spec.Bust, "bust", false, "also request with a random query parameter (is the query string in the cache key?)")
	noEnc := fs.Bool("no-enc", false, "skip the Accept-Encoding comparison (gzip, br, identity)")
	fs.Var(&headers, "H", "extra request header 'Name: value' (repeatable), e.g. Cookie or Authorization")
	fs.StringVar(&ua, "A", "", "User-Agent preset key or raw UA")
	fs.StringVar(&spec.HTTPVersion, "http", "auto", "HTTP version: auto, 1.1, 2")
	fs.BoolVar(&spec.Insecure, "k", false, "skip TLS verification")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: cache <url> [-n 3] [--resolve ip] [--bust] [--no-enc] [-H 'Cookie: …']")
	}
	spec.URL = pos[0]
	spec.SkipEncodings = *noEnc
	if spec.DelayMs == 0 {
		spec.DelayMs = -1 // explicit --delay 0 means no pause
	}
	for _, h := range headers {
		n, v, _ := strings.Cut(h, ":")
		spec.Headers = append(spec.Headers, probe.Header{Name: strings.TrimSpace(n), Value: strings.TrimSpace(v)})
	}
	if ua != "" {
		p := probe.FindUAPreset(ua)
		spec.Headers = append(spec.Headers, probe.Header{Name: "User-Agent", Value: p.UserAgent})
		spec.Headers = append(spec.Headers, p.Headers...)
	}
	run := c.svc.Cache(c.ctx, spec)
	if c.json {
		c.emit(view.CacheOf(run.HistoryID, run.Result))
		return nil
	}
	printCache(run)
	return nil
}

func cacheNormColor(s string) string {
	switch s {
	case "HIT", "REVALIDATED", "UPDATING":
		return green(s)
	case "MISS", "EXPIRED":
		return yellow(s)
	case "BYPASS", "STALE":
		return red(s)
	case "":
		return dim("—")
	}
	return cyan(s)
}

func printCacheTries(title string, ts []probe.CacheTry) {
	if len(ts) == 0 {
		return
	}
	fmt.Println(dim("  " + title))
	for _, t := range ts {
		if t.Status == 0 {
			fmt.Printf("    %-8s %s\n", t.Label, red("error: "+t.Error))
			continue
		}
		cs := cacheNormColor(t.Norm)
		extra := []string{}
		if t.Age != "" {
			extra = append(extra, "age "+t.Age)
		}
		if t.ContentEncoding != "" || t.AcceptEncoding != "" {
			extra = append(extra, "enc "+orDash(t.ContentEncoding))
		}
		if t.Colo != "" {
			extra = append(extra, t.Colo)
		}
		extra = append(extra, fmt.Sprintf("%.0fms", t.TotalMs))
		if t.Blocked != "" {
			extra = append(extra, red(t.Blocked))
		}
		fmt.Printf("    %-8s %s %s  %s\n", t.Label, statusColor(t.Status), padANSI(cs, utf8.RuneCountInString(orDash(t.Norm)), 11), dim(strings.Join(extra, " · ")))
	}
}

func printCache(run *service.CacheRun) {
	r := run.Result
	head := r.URL
	if r.CDN != "" {
		head += "  " + orange(r.CDN)
		if len(r.Colos) > 0 {
			head += " · " + strings.Join(r.Colos, ", ")
		}
	}
	fmt.Printf("%s %s\n", bold("Cache"), head)
	printFlags(r.Flags)
	if r.Error != "" {
		fmt.Println("  " + red("error: "+r.Error))
	}
	if len(r.Tries) > 0 {
		t := r.Tries[len(r.Tries)-1]
		kv("cache-control", t.CacheControl)
		kv("cdn-cc", t.CDNCacheControl)
		kv("cf-cdn-cc", t.CFCDNCacheControl)
		kv("vary", t.Vary)
		if len(t.SetCookies) > 0 {
			kv("set-cookie", strings.Join(t.SetCookies, ", "))
		}
		kv("etag", t.ETag)
		kv("last-modified", t.LastModified)
		kv("expires", t.Expires)
		kv("content-type", t.ContentType)
	}
	printCacheTries("tries", r.Tries)
	printCacheTries("cache-key test (random query string)", r.Bust)
	printCacheTries("Accept-Encoding", r.Encodings)
	if len(r.Findings) > 0 {
		fmt.Println(dim("  findings"))
	}
	for _, f := range r.Findings {
		mark := map[string]string{"ok": green("✓"), "warn": yellow("!"), "bad": red("✗")}[f.Level]
		if mark == "" {
			mark = blue("i")
		}
		fmt.Printf("   %s %s\n", mark, levelColor(f.Level, f.Title))
		if f.Detail != "" {
			fmt.Println("     " + f.Detail)
		}
		if f.Evidence != "" {
			fmt.Println("     " + dim("← "+f.Evidence))
		}
	}
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

// printCFTiming prints the Cloudflare Server-Timing split under a request's timings.
func printCFTiming(t *probe.CFTiming) {
	if t == nil {
		return
	}
	var parts []string
	ms := func(label string, v *float64) {
		if v != nil {
			parts = append(parts, fmt.Sprintf("%s %.0f", label, *v))
		}
	}
	ms("edge", t.EdgeMs)
	ms("origin", t.OriginMs)
	ms("worker", t.WorkerMs)
	line := ""
	if len(parts) > 0 {
		line = strings.Join(parts, " · ") + " ms"
	}
	if t.CacheStatus != "" {
		line = strings.TrimPrefix(line+" · cache "+t.CacheStatus, " · ")
	}
	if l := t.L4; l != nil {
		var l4 []string
		if l.RTTMs != nil {
			l4 = append(l4, fmt.Sprintf("client RTT %.1f ms", *l.RTTMs))
		}
		if l.MinRTTMs != nil {
			l4 = append(l4, fmt.Sprintf("min %.1f", *l.MinRTTMs))
		}
		if l.Lost != nil && l.Retrans != nil {
			l4 = append(l4, fmt.Sprintf("lost %d retrans %d", *l.Lost, *l.Retrans))
		}
		if len(l4) > 0 {
			line = strings.TrimPrefix(line+" · "+firstNonEmpty(l.Proto, "L4")+" "+strings.Join(l4, ", "), " · ")
		}
	}
	kv("server-timing", line)
}
