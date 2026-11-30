package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/har"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// har imports a browser HAR export.
func (c *cli) har(args []string) error {
	fs := flag.NewFlagSet("har", flag.ContinueOnError)
	slow := fs.Float64("slow", har.DefaultSlowMs, "wait (time to first byte) in ms above which a request is slow")
	all := fs.Bool("all", false, "list every request, not just the notable ones")
	full := fs.Bool("full", false, "with --json: emit the whole sanitised import (every entry with headers)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: har <file.har> [--slow 1000] [--all]")
	}
	data, err := readHARFile(pos[0])
	if err != nil {
		return err
	}
	run, err := c.svc.ImportHARWith(data, pos[0], har.Options{SlowMs: *slow})
	if err != nil {
		return err
	}
	if c.json {
		if *full {
			c.emit(run)
		} else {
			c.emit(harCompact(run, *all))
		}
		return nil
	}
	printHAR(run, *all)
	return nil
}

// readHARFile reads a .har / .json file within the size cap.
func readHARFile(path string) ([]byte, error) {
	ext := strings.ToLower(path)
	if !strings.HasSuffix(ext, ".har") && !strings.HasSuffix(ext, ".json") {
		return nil, fmt.Errorf("%s: expected a .har or .json file", path)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > har.MaxBytes {
		return nil, fmt.Errorf("%s is %.1f MB; the limit is %d MB — export fewer requests (filter the Network panel) and try again", path, float64(fi.Size())/(1<<20), har.MaxBytes>>20)
	}
	return os.ReadFile(path)
}

func printHAR(run *service.HARRun, all bool) {
	r := run.Result
	s := r.Summary
	meta := []string{fmt.Sprintf("%d requests", s.Requests), fmt.Sprintf("%d hosts", len(s.Hosts))}
	if r.Creator != "" {
		meta = append([]string{r.Creator}, meta...)
	}
	if r.DurationMs > 0 {
		meta = append(meta, fmt.Sprintf("%.1fs", r.DurationMs/1000))
	}
	fmt.Printf("%s %s  %s\n", bold("HAR"), r.Name, dim(strings.Join(meta, " · ")))
	rd := r.Redactions
	fmt.Println(dim(fmt.Sprintf("redacted on import: %d header values · %d URLs · %d request bodies · %d response bodies · %d cookie lists",
		rd.Headers, rd.URLs, rd.PostData, rd.Bodies, rd.Cookies)))
	for _, w := range r.Warnings {
		fmt.Println(yellow("! " + w))
	}

	var codes []string
	for k := range s.ByStatus {
		codes = append(codes, k)
	}
	sort.Strings(codes)
	var st []string
	for _, k := range codes {
		code, _ := strconv.Atoi(k)
		st = append(st, statusColor(code)+dim("×"+strconv.Itoa(s.ByStatus[k])))
	}
	fmt.Println()
	kv("Status", strings.Join(st, "  "))
	if len(s.CDNs) > 0 {
		var cd []string
		for k, v := range s.CDNs {
			cd = append(cd, fmt.Sprintf("%s×%d", k, v))
		}
		sort.Strings(cd)
		kv("CDNs", strings.Join(cd, "  "))
	}
	fmt.Println()
	fmt.Println(bold("Hosts"))
	for i, h := range s.Hosts {
		if i >= 15 {
			fmt.Println(dim(fmt.Sprintf("  … %d more", len(s.Hosts)-i)))
			break
		}
		extra := ""
		if h.Blocked > 0 {
			extra += red(fmt.Sprintf(" %d blocked", h.Blocked))
		}
		if h.Errors == 1 {
			extra += yellow(" 1 error")
		} else if h.Errors > 1 {
			extra += yellow(fmt.Sprintf(" %d errors", h.Errors))
		}
		cdn := h.CDN
		if h.Cloudflare {
			cdn = orange(firstNonEmpty(cdn, "Cloudflare"))
		}
		fmt.Printf("  %s %4d  %s%s\n", pad(h.Host, 44), h.Requests, cdn, extra)
	}
	section := func(title string, idx []int, color func(string) string) {
		if len(idx) == 0 {
			return
		}
		fmt.Println()
		fmt.Println(color(fmt.Sprintf("%s (%d)", title, len(idx))))
		for k, i := range idx {
			if k >= 40 {
				fmt.Println(dim(fmt.Sprintf("  … %d more (use --all or the app)", len(idx)-k)))
				break
			}
			if e := r.ByIndex(i); e != nil {
				printHAREntry(e)
			}
		}
	}
	section("Blocked / challenged", s.Blocked, red)
	section("Cloudflare 52x origin errors", s.OriginErrors, red)
	section("Failed / 5xx", s.Errors, yellow)
	section(fmt.Sprintf("Slow (wait > %.0fms)", r.SlowMs), s.Slow, yellow)
	if len(s.Rays) > 0 {
		fmt.Println()
		fmt.Println(bold(fmt.Sprintf("Ray IDs (%d)", len(s.Rays))))
		for k, ray := range s.Rays {
			if k >= 30 {
				fmt.Println(dim(fmt.Sprintf("  … %d more", len(s.Rays)-k)))
				break
			}
			var refs []string
			for _, i := range ray.Entries {
				refs = append(refs, "#"+strconv.Itoa(i))
			}
			fmt.Printf("  %s  %s  %s\n", orange(ray.RayID), pad(ray.Colo, 4), dim(strings.Join(refs, " ")))
		}
		fmt.Println(dim("  look one up: rayscope-cli cf ray <ray-id> --zone <host>"))
	}
	if all {
		fmt.Println()
		fmt.Println(bold("All requests"))
		for i := range r.Entries {
			printHAREntry(&r.Entries[i])
		}
	}
	if run.HistoryID != "" {
		fmt.Println()
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

// printHARData prints a stored "har" history entry; false if it can't be read.
func printHARData(data json.RawMessage) bool {
	var r har.Result
	if json.Unmarshal(data, &r) != nil {
		return false
	}
	printHAR(&service.HARRun{Result: &r}, false)
	return true
}

func printHAREntry(e *har.Entry) {
	var notes []string
	if b := e.Block; b != nil && b.Blocked {
		n := b.Vendor + " · " + b.Kind
		if b.Code != "" {
			n += " " + b.Code
		}
		notes = append(notes, red(n))
	}
	if e.Error != "" {
		notes = append(notes, yellow(e.Error))
	}
	if e.Title != "" {
		notes = append(notes, dim("“"+e.Title+"”"))
	}
	if e.Slow {
		notes = append(notes, yellow(fmt.Sprintf("wait %.0fms", e.Timings.Wait)))
	}
	if e.RayID != "" {
		notes = append(notes, orange(e.RayID))
	}
	fmt.Printf("  %s %s %s %s %s\n", dim(pad("#"+strconv.Itoa(e.Index), 5)), statusColor(e.Status), pad(e.Method, 6), pad(e.URL, 70), strings.Join(notes, "  "))
}
