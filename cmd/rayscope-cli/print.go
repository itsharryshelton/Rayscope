package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

var useColor = func() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

func paint(code, s string) string {
	if !useColor || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func bold(s string) string   { return paint("1", s) }
func dim(s string) string    { return paint("2", s) }
func red(s string) string    { return paint("31", s) }
func green(s string) string  { return paint("32", s) }
func yellow(s string) string { return paint("33", s) }
func blue(s string) string   { return paint("34", s) }
func cyan(s string) string   { return paint("36", s) }
func orange(s string) string { return paint("38;5;208", s) }

func statusColor(code int) string {
	s := fmt.Sprint(code)
	switch {
	case code == 0:
		return red("ERR")
	case code < 300:
		return green(s)
	case code < 400:
		return cyan(s)
	case code < 500:
		return yellow(s)
	}
	return red(s)
}

func levelColor(l, s string) string {
	switch l {
	case "ok":
		return green(s)
	case "warn":
		return yellow(s)
	case "bad":
		return red(s)
	}
	return blue(s)
}

func printFlags(fs []probe.Flag) {
	if len(fs) == 0 {
		return
	}
	var parts []string
	for _, f := range fs {
		parts = append(parts, levelColor(f.Level, "["+f.Text+"]"))
	}
	fmt.Println("  " + strings.Join(parts, " "))
}

func kv(k, v string) {
	if v == "" {
		return
	}
	fmt.Printf("  %-14s %s\n", dim(k), v)
}

var highlight = map[string]func(string) string{
	"server": orange, "cf-ray": orange, "cf-cache-status": orange, "cf-mitigated": red, "x-amz-cf-pop": orange,
	"x-amz-cf-id": orange, "x-cache": orange, "location": cyan, "age": cyan, "cache-control": cyan, "alt-svc": cyan,
	"strict-transport-security": green, "x-served-by": orange, "x-vercel-id": orange, "via": orange,
	"set-cookie": blue, "content-type": cyan,
}

func printRequest(run *service.RequestRun, verbose bool, bodyChars int) {
	r := run.Result
	for i, h := range r.Hops {
		if len(r.Hops) > 1 {
			fmt.Println(dim(fmt.Sprintf("── hop %d/%d ─────────────────────────────", i+1, len(r.Hops))))
		}
		fmt.Printf("%s %s %s  %s\n", bold(h.Method), h.URL, dim(h.Proto), statusColor(h.Status)+" "+h.StatusText)
		printFlags(h.Detect.Flags)
		if b := h.Detect.Block; b != nil && b.Blocked {
			code := ""
			if b.Code != "" {
				code = " " + b.Code
			}
			fmt.Println("  " + red(bold("BLOCK ")+b.Vendor+" · "+b.Kind+code) + dim(" ("+b.Source+")"))
			if b.Detail != "" {
				fmt.Println("        " + b.Detail)
			}
		}
		cf := ""
		if h.RemoteIsCF {
			cf = orange(" [Cloudflare IP]")
		}
		kv("remote", h.RemoteAddr+cf+dim(" via "+h.ResolvedBy))
		if len(h.ResolvedIPs) > 0 {
			kv("dns", strings.Join(h.ResolvedIPs, ", "))
		}
		kv("cdn", strings.Join(h.Detect.Stack, " → "))
		if h.Detect.RayID != "" {
			kv("ray", orange(h.Detect.RayID)+"  "+h.Detect.Colo+" "+dim(h.Detect.ColoName))
		} else if h.Detect.Colo != "" {
			kv("pop", h.Detect.Colo+" "+dim(h.Detect.ColoName))
		}
		if t := h.TLS; t != nil {
			v := t.Version + " · " + t.Cipher
			if t.KeyExchange != "" {
				v += " · " + t.KeyExchange
			}
			if t.ALPN != "" {
				v += " · alpn " + t.ALPN
			}
			kv("tls", v)
			if t.Client != nil {
				kv("client", clientLine(t.Client))
			}
			if len(t.Chain) > 0 {
				l := t.Chain[0]
				trust := green("trusted")
				if !t.Verified {
					trust = red("NOT TRUSTED " + t.VerifyError)
				}
				kv("cert", fmt.Sprintf("%s  issuer %s  %dd left  %s", l.CommonName, firstNonEmpty(l.IssuerOrg, l.IssuerCN), l.DaysLeft, trust))
			}
		}
		tm := h.Timing
		kv("timing", fmt.Sprintf("dns %.0f · connect %.0f · tls %.0f · wait %.0f · transfer %.0f · total %s ms",
			tm.DNSMs, tm.ConnectMs, tm.TLSMs, tm.WaitMs, tm.TransferMs, bold(fmt.Sprintf("%.0f", tm.TotalMs)))+h3TimingNote(h.Proto))
		printCFTiming(h.Detect.CFTiming)
		if verbose {
			fmt.Println(dim("  > request headers"))
			for _, rh := range h.RequestHeaders {
				fmt.Printf("    %s: %s\n", dim(rh.Name), rh.Value)
			}
		}
		fmt.Println(dim("  < response headers"))
		for _, rh := range h.Headers {
			name := rh.Name
			if f, ok := highlight[name]; ok {
				name = f(name)
			} else if strings.HasPrefix(name, "cf-") {
				name = orange(name)
			} else {
				name = dim(name)
			}
			fmt.Printf("    %s: %s\n", name, rh.Value)
		}
		if h.Error != "" {
			fmt.Println("  " + red("error: "+h.Error))
		}
		if i == len(r.Hops)-1 && bodyChars > 0 && h.Body != "" {
			body := h.Body
			if len([]rune(body)) > bodyChars {
				body = string([]rune(body)[:bodyChars]) + dim("…")
			}
			fmt.Println(dim(fmt.Sprintf("  body (%d bytes, %s)", h.BodyBytes, h.ContentType)))
			for _, line := range strings.Split(body, "\n") {
				fmt.Println("    " + line)
			}
		} else if h.BodyNote != "" {
			fmt.Println(dim("  body: " + h.BodyNote))
		}
	}
	if r.Error != "" && (len(r.Hops) == 0 || r.Final().Error == "") {
		fmt.Println(red("error: " + r.Error))
	}
	fmt.Println(dim("curl: ") + dim(strings.ReplaceAll(r.Curl, "\n", "\n      ")))
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

func printTLS(run *service.TLSRun, pem bool) {
	r := run.Result
	cf := ""
	if r.IsCloudflareIP {
		cf = orange(" [Cloudflare IP]")
	}
	fmt.Printf("%s %s:%d  %s%s  sni=%s\n", bold("TLS"), r.Host, r.Port, r.IP, cf, r.SNI)
	printFlags(r.Flags)
	if r.Error != "" {
		fmt.Println("  " + red("error: "+r.Error))
	}
	if n := r.Negotiated; n != nil {
		kv("version", n.Version)
		kv("cipher", n.Cipher)
		kv("key exchange", n.KeyExchange)
		kv("alpn", n.ALPN)
		kv("timing", fmt.Sprintf("connect %.0f ms · handshake %.0f ms", r.ConnectMs, r.HandshakeMs))
		fmt.Println(dim("  chain"))
		for i, c := range n.Chain {
			fmt.Printf("   %d %s\n", i, bold(firstNonEmpty(c.CommonName, c.Subject)))
			fmt.Printf("     issuer  %s\n", c.Issuer)
			fmt.Printf("     valid   %s → %s (%d days left)\n", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"), c.DaysLeft)
			fmt.Printf("     key     %s · %s\n", c.KeyType, c.SigAlg)
			if len(c.SANs) > 0 {
				sans := c.SANs
				more := ""
				if len(sans) > 12 {
					more = fmt.Sprintf(" … +%d", c.SANCount-12)
					sans = sans[:12]
				}
				fmt.Printf("     sans    %s%s\n", strings.Join(sans, ", "), more)
			}
			fmt.Printf("     sha256  %s\n", dim(c.SHA256))
			if pem {
				fmt.Print(c.PEM)
			}
		}
	}
	if len(r.Versions) > 0 {
		fmt.Println(dim("  protocol support"))
		for _, v := range r.Versions {
			mark := red("✗")
			if v.Supported {
				mark = green("✓")
			}
			fmt.Printf("   %s %-8s %s %s\n", mark, v.Version, v.Cipher, dim(v.KeyExchange))
		}
	}
	if len(r.Groups) > 0 {
		fmt.Println(dim("  key exchange groups (TLS 1.3)"))
		for _, g := range r.Groups {
			mark := red("✗")
			if g.Supported {
				mark = green("✓")
			}
			pq := ""
			if g.PostQuantum {
				pq = cyan(" post-quantum")
			}
			fmt.Printf("   %s %s%s\n", mark, g.Group, pq)
		}
	}
	if len(r.Ciphers) > 0 {
		fmt.Println(dim("  TLS ≤1.2 cipher suites accepted"))
		for _, c := range r.Ciphers {
			if c.Supported {
				name := c.Name
				if c.Insecure {
					name = yellow(name + " (weak)")
				}
				fmt.Println("   " + name)
			}
		}
	}
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

func printDNS(run *service.DNSRun) {
	r := run.Result
	fmt.Printf("%s %s\n", bold("DNS"), r.Name)
	printFlags(r.Flags)
	if r.Error != "" {
		fmt.Println(red("error: " + r.Error))
	}
	sort.SliceStable(r.Answers, func(i, j int) bool { return r.Answers[i].Type < r.Answers[j].Type })
	for _, a := range r.Answers {
		status := a.Status
		if status != "NOERROR" {
			status = yellow(status)
		} else {
			status = dim(status)
		}
		fmt.Printf("  %-6s %-11s %s %s\n", bold(a.Type), a.Resolver, status, dim(fmt.Sprintf("%.0fms", a.Ms)))
		if a.Error != "" {
			fmt.Println("         " + dim(a.Error))
		}
		for _, rec := range a.Records {
			cf := ""
			if rec.Cloudflare {
				cf = orange(" [Cloudflare]")
			}
			ttl := ""
			if rec.TTL > 0 {
				ttl = dim(fmt.Sprintf(" ttl=%d", rec.TTL))
			}
			fmt.Printf("         %s%s%s\n", rec.Data, cf, ttl)
		}
	}
	printDNSChecks(r.Zone, r.Checks)
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

func printMatrix(run *service.MatrixRun) {
	r := run.Result
	fmt.Printf("%s %s\n", bold("403 matrix"), probe.Normalize(r.Spec.Base).URL)
	printFlags(r.Flags)
	lw := matrixLabelWidth(r.Rows)
	fmt.Printf("  %s %-6s %-5s %-6s %-6s %-22s %-28s %s\n", dim(pad("client", lw)), dim("method"), dim("http"), dim("status"), dim("colo"), dim("ray"), dim("block"), dim("title"))
	for _, row := range r.Rows {
		block := ""
		if row.Block != nil && row.Block.Blocked {
			block = row.Block.Kind
			if row.Block.Code != "" {
				block += " " + row.Block.Code
			}
			block = red(pad(block, 28))
		} else {
			block = pad("", 28)
		}
		status := statusColor(row.Status)
		if row.Error != "" && row.Status == 0 {
			block = red(pad(row.Error, 28))
		}
		fmt.Printf("  %s %-6s %-5s %s %-6s %-22s %s %s\n", pad(row.Label, lw), row.Method, row.HTTPVersion,
			padANSI(status, len(fmt.Sprint(row.Status)), 6), row.Colo, row.RayID, block, dim(row.Title))
	}
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

func pad(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s + strings.Repeat(" ", n-len(r))
}

func padANSI(s string, visible, n int) string {
	if visible >= n {
		return s
	}
	return s + strings.Repeat(" ", n-visible)
}

func printCompare(run *service.CompareRun) {
	r := run.Result
	fmt.Printf("%s %s\n", bold("Compare"), probe.Normalize(r.Spec.A).URL)
	printFlags(r.Flags)
	ha, hb := r.A.Final(), r.B.Final()
	line := func(label string, rr *probe.RequestResult, h *probe.Hop) {
		if h == nil {
			fmt.Printf("  %-22s %s\n", bold(label), red(rr.Error))
			return
		}
		fmt.Printf("  %-22s %s  %s  %s  %s\n", bold(label), statusColor(h.Status), h.RemoteIP, strings.Join(h.Detect.Stack, "→"), dim(h.Detect.RayID))
		if h.Error != "" {
			fmt.Println("    " + red(h.Error))
		}
	}
	line(r.LabelA, r.A, ha)
	line(r.LabelB, r.B, hb)
	fmt.Printf("  %-30s %-40s %s\n", dim("header"), dim(r.LabelA), dim(r.LabelB))
	same := 0
	for _, d := range r.Headers {
		if d.State == "same" {
			same++
			continue
		}
		col := yellow
		if d.State == "a-only" || d.State == "b-only" {
			col = cyan
		}
		fmt.Printf("  %-30s %-40s %s\n", col(pad(d.Name, 30)), pad(orDash(d.A), 40), orDash(d.B))
	}
	fmt.Println(dim(fmt.Sprintf("  %d identical headers hidden", same)))
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return strings.ReplaceAll(s, "\n", " | ")
}

func printTrace(run *service.TraceRun) {
	r := run.Result
	fmt.Printf("%s %s  %s\n", bold("Trace"), r.URL, statusColor(r.Status))
	if r.Error != "" {
		fmt.Println("  " + red(r.Error))
	}
	for _, f := range r.Fields {
		v := f.Value
		if f.Name == "colo" && r.ColoName != "" {
			v = orange(v) + " " + dim(r.ColoName)
		}
		kv(f.Name, v)
	}
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}

func printHistory(es []store.Entry) {
	if len(es) == 0 {
		fmt.Println(dim("no history yet"))
		return
	}
	for _, e := range es {
		mark := green("●")
		switch e.Status {
		case "warn":
			mark = yellow("●")
		case "bad":
			mark = red("●")
		}
		notes := ""
		if len(e.Notes) > 0 {
			notes = cyan(fmt.Sprintf(" ✎%d", len(e.Notes)))
		}
		fmt.Printf("%s %s %-8s %-4s %s%s\n   %s\n", mark, dim(e.ID), e.Kind, dim(e.Source), pad(e.Title, 70), notes, dim(e.Summary))
	}
}

func printEntry(e *store.Entry) {
	fmt.Printf("%s %s · %s · %s\n", bold(e.Title), dim(e.ID), e.Kind, e.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Println("  " + e.Summary)
	for _, n := range e.Notes {
		fmt.Printf("  %s %s: %s\n", cyan("✎"), bold(n.Author), n.Text)
	}
	switch e.Kind {
	case "har":
		if printHARData(e.Data) { // har.go
			return
		}
	case "request":
		var r probe.RequestResult
		if json.Unmarshal(e.Data, &r) == nil {
			printRequest(&service.RequestRun{Result: &r}, false, 400)
			return
		}
	case "tls":
		var r probe.TLSResult
		if json.Unmarshal(e.Data, &r) == nil {
			printTLS(&service.TLSRun{Result: &r}, false)
			return
		}
	case "dns":
		var r probe.DNSResult
		if json.Unmarshal(e.Data, &r) == nil {
			printDNS(&service.DNSRun{Result: &r})
			return
		}
	case "takeover":
		var r probe.TakeoverResult
		if json.Unmarshal(e.Data, &r) == nil {
			printTakeover(&service.TakeoverRun{Result: &r}, true)
			return
		}
	case "matrix":
		var r probe.MatrixResult
		if json.Unmarshal(e.Data, &r) == nil {
			printMatrix(&service.MatrixRun{Result: &r})
			return
		}
	case "compare":
		var r probe.CompareResult
		if json.Unmarshal(e.Data, &r) == nil {
			printCompare(&service.CompareRun{Result: &r})
			return
		}
	case "trace":
		var r probe.TraceResult
		if json.Unmarshal(e.Data, &r) == nil {
			printTrace(&service.TraceRun{Result: &r})
			return
		}
	case "suite":
		var r suite.Run
		if json.Unmarshal(e.Data, &r) == nil {
			printSuiteRun(&service.SuiteRun{Result: &r})
			return
		}
	case "ray":
		var r cfcli.RayResult
		if json.Unmarshal(e.Data, &r) == nil {
			printRay(&r)
			return
		}
	case "cache":
		var r probe.CacheResult
		if json.Unmarshal(e.Data, &r) == nil {
			printCache(&service.CacheRun{Result: &r})
			return
		}
	}
	os.Stdout.Write(e.Data)
	fmt.Println()
}

func printSuiteRun(run *service.SuiteRun) {
	r := run.Result
	summary := fmt.Sprintf("%d passed, %d failed, %d skipped in %.0fms", r.Passed, r.Failed, r.Skipped, r.DurationMs)
	if r.Failed > 0 {
		summary = red(summary)
	} else {
		summary = green(summary)
	}
	fmt.Printf("%s %s  %s\n", bold("Suite"), r.SuiteName, summary)
	for _, t := range r.Results {
		mark := green("✓")
		if t.Skipped {
			mark = dim("-")
		} else if !t.Pass {
			mark = red("✗")
		}
		fmt.Printf("  %s %-40s %s %s %s\n", mark, pad(t.Name, 40), statusColor(t.Status), dim(t.Colo), dim(fmt.Sprintf("%.0fms", t.TotalMs)))
		for _, c := range t.Checks {
			if !c.Pass {
				fmt.Printf("      %s %s %s\n", red("✗"), c.Desc, dim("got: "+c.Actual))
			}
		}
	}
	if run.HistoryID != "" {
		fmt.Println(dim("saved: " + run.HistoryID))
	}
}
