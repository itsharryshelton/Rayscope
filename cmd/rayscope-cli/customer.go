package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/nmap"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
)

func (c *cli) expose(args []string) error {
	fs := flag.NewFlagSet("expose", flag.ContinueOnError)
	var ips multi
	fs.Var(&ips, "ip", "candidate origin IP to test directly (repeatable)")
	path := fs.String("path", "/", "request path")
	fromCust := fs.Bool("from-customer", false, "take candidate IPs from the active customer's pulled DNS")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: expose <host> [--ip 203.0.113.10 ...] [--from-customer]")
	}
	host := pos[0]
	origins := []string(ips)
	if *fromCust {
		if id := c.svc.Store.ActiveCustomer(); id != "" {
			if snap, _ := c.svc.CFData(id); snap != nil {
				edge := c.svc.EdgePrefixes(id)
				for _, cand := range snap.OriginCandidates(edge...) {
					if strings.EqualFold(cand.Host, host) {
						origins = append(origins, cand.IPs...)
					}
				}
				if len(origins) == 0 {
					origins = snap.AllOriginIPs(edge...)
				}
			}
		}
	}
	run := c.svc.ExposureRun(c.ctx, exposure.Spec{Host: host, OriginIPs: origins, Path: *path})
	if c.json {
		c.emit(run)
		return nil
	}
	r := run.Result
	if r.Error != "" {
		return errors.New(r.Error)
	}
	fmt.Printf("%s  %s\n", bold(r.Host), dim(edgeDesc(r)))
	printFlags(r.Flags)
	for _, o := range r.Origins {
		fmt.Printf("\n  %s  %s\n", bold(o.IP), verdictColor(o.Verdict))
		fmt.Println("    " + o.Detail)
		var bits []string
		if o.Status != 0 {
			bits = append(bits, fmt.Sprintf("HTTP %d", o.Status))
		}
		if o.Server != "" {
			bits = append(bits, "server "+o.Server)
		}
		if o.CertIssuer != "" {
			bits = append(bits, "cert "+o.CertIssuer)
		}
		if o.OriginCA {
			bits = append(bits, "Origin CA")
		}
		if len(bits) > 0 {
			fmt.Println("    " + dim(strings.Join(bits, " · ")))
		}
		for _, p := range o.Ports {
			fmt.Printf("    %s %s\n", dim(fmt.Sprintf(":%-3d %-5s", p.Port, p.Scheme)), portLine(p))
		}
	}
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

func edgeDesc(r *exposure.Result) string {
	if r.BehindCF {
		return "behind Cloudflare"
	}
	if r.EdgeCDN != "" {
		return "edge: " + r.EdgeCDN
	}
	return "edge characterised"
}

func verdictColor(v string) string {
	switch v {
	case "exposed":
		return red("EXPOSED")
	case "protected":
		return green("PROTECTED")
	case "unreachable":
		return green("UNREACHABLE") + dim(" (from here, :443 and :80)")
	case "reachable":
		return yellow("REACHABLE") + dim(" (off-Cloudflare, plain HTTP :80)")
	case "cloudflare":
		return cyan("cloudflare edge")
	default:
		return yellow(strings.ToUpper(v))
	}
}

// portLine describes one per-port origin probe.
func portLine(p exposure.PortProbe) string {
	if !p.Reached {
		return dim("no response · " + p.Error)
	}
	bits := []string{fmt.Sprintf("HTTP %d", p.Status)}
	if p.ViaCloudflare {
		bits = append(bits, "via Cloudflare")
	}
	if p.Location != "" {
		bits = append(bits, "→ "+p.Location)
	}
	if p.Server != "" {
		bits = append(bits, "server "+p.Server)
	}
	if p.Title != "" {
		bits = append(bits, fmt.Sprintf("title %q", p.Title))
	}
	if p.ServesSiteBody {
		bits = append(bits, "same page as edge")
	}
	if p.Parked {
		bits = append(bits, "parking page")
	}
	return strings.Join(bits, " · ")
}

func (c *cli) scan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	profile := fs.String("profile", "common", "port profile: web, common, top100, top1000, full")
	ports := fs.String("ports", "", "explicit ports e.g. 22,80,443,8000-8100 (overrides profile)")
	sv := fs.Bool("sV", false, "service/version detection")
	var scripts multi
	fs.Var(&scripts, "script", "safe NSE script (repeatable): "+strings.Join(nmap.AllowedScripts, ", "))
	timeout := fs.Int("timeout", 600, "overall host timeout (seconds)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("usage: scan <target...> [--profile common] [--ports 80,443] [--sV] [--script ssl-cert]")
	}
	run := c.svc.NmapRun(c.ctx, nmap.Spec{Targets: pos, Profile: *profile, Ports: *ports, ServiceVersion: *sv, Scripts: []string(scripts), TimeoutSec: *timeout})
	if c.json {
		c.emit(run)
		return nil
	}
	r := run.Result
	fmt.Println(dim(r.Command))
	if r.Error != "" && len(r.Hosts) == 0 {
		return errors.New(r.Error)
	}
	printFlags(r.Flags)
	for _, h := range r.Hosts {
		name := h.Address
		if len(h.Hostnames) > 0 {
			name += " (" + strings.Join(h.Hostnames, ", ") + ")"
		}
		cf := ""
		if h.IsCloudflare {
			cf = cyan(" [Cloudflare edge]")
		}
		fmt.Printf("\n%s %s%s\n", bold(name), dim(h.State), cf)
		open := false
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			open = true
			svc := p.Service
			if p.Product != "" {
				svc = strings.TrimSpace(p.Product + " " + p.Version)
			}
			fmt.Printf("  %s/%s  %-18s %s %s\n", bold(fmt.Sprint(p.Port)), p.Protocol, svc, riskTag(p.Risk), dim(p.Note))
			for _, s := range p.Scripts {
				fmt.Printf("      %s %s\n", dim(s.ID+":"), firstLineOf(s.Output))
			}
		}
		if !open {
			fmt.Println(dim("  no open ports"))
		}
	}
	if run.HistoryID != "" {
		fmt.Println(dim("\nhistory " + run.HistoryID))
	}
	return nil
}

func riskTag(r string) string {
	switch r {
	case "bad":
		return red("HIGH-RISK")
	case "warn":
		return yellow("notable")
	default:
		return ""
	}
}

func firstLineOf(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i]) + " …"
	}
	return s
}

func (c *cli) customer(args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	st := c.svc.Store
	switch sub {
	case "list", "ls":
		cs, err := st.ListCustomers()
		if err != nil {
			return err
		}
		if c.json {
			c.emit(map[string]any{"active": st.ActiveCustomer(), "customers": cs})
			return nil
		}
		active := st.ActiveCustomer()
		if len(cs) == 0 {
			fmt.Println(dim("no customers — add one: rayscope-cli customer add <name> --profile <cf-profile>"))
		}
		for _, cu := range cs {
			mark := "  "
			if cu.ID == active {
				mark = green("* ")
			}
			fmt.Printf("%s%-22s %-28s %s\n", mark, bold(cu.ID), cu.Name, dim(cu.Summary))
		}
	case "show", "get":
		if len(args) < 1 {
			return errors.New("usage: customer show <id>")
		}
		cu, err := st.GetCustomer(args[0])
		if err != nil {
			return err
		}
		c.emit(cu)
	case "use", "active":
		if len(args) < 1 {
			fmt.Println(st.ActiveCustomer())
			return nil
		}
		id := args[0]
		if id == "none" || id == "-" || id == "clear" {
			id = ""
		}
		if err := st.SetActiveCustomer(id); err != nil {
			return err
		}
		fmt.Println("active customer:", orDash(st.ActiveCustomer()))
	case "add", "save", "edit":
		return c.customerAdd(args)
	case "rm", "delete":
		if len(args) < 1 {
			return errors.New("usage: customer rm <id>")
		}
		return st.DeleteCustomer(args[0])
	case "pull":
		fs := flag.NewFlagSet("customer pull", flag.ContinueOnError)
		settings := fs.Bool("settings", true, "also read origin-protection zone settings")
		full := fs.Bool("full", false, "full config: rules, page rules, Workers routes, LB, certificates, custom hostnames, DNSSEC, Tunnels (slower)")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		id := st.ActiveCustomer()
		if len(pos) > 0 {
			id = pos[0]
		}
		if id == "" {
			return errors.New("usage: customer pull <id> (or set an active customer)")
		}
		pr, err := c.svc.CFPullWith(c.ctx, id, service.PullOptions{Settings: *settings, Full: *full})
		if err != nil {
			return err
		}
		if c.json {
			c.emit(pr)
			return nil
		}
		fmt.Printf("%s: %s\n", bold(pr.Customer.Name), pr.Customer.Summary)
		cands := pr.Snapshot.OriginCandidates(c.svc.EdgePrefixes(pr.Customer.ID)...)
		if len(cands) > 0 {
			fmt.Println(dim("\norigin IPs visible in DNS (candidates for exposure testing):"))
			for _, cd := range cands {
				px := ""
				if cd.Proxied {
					px = cyan(" proxied")
				}
				fmt.Printf("  %-34s %s%s\n", cd.Host, strings.Join(cd.IPs, ", "), px)
			}
		}
		for _, e := range pr.Snapshot.Errors {
			fmt.Println(yellow("! " + e))
		}
		if pr.Diff != nil {
			fmt.Println(dim("\nsince the last pull:"))
			printDiff(pr.Diff)
		}
	case "audit":
		return c.customerAudit(args)
	case "diff", "changes":
		return c.customerDiff(args)
	default:
		return fmt.Errorf("unknown customer subcommand %q", sub)
	}
	return nil
}

func (c *cli) customerAdd(args []string) error {
	fs := flag.NewFlagSet("customer add", flag.ContinueOnError)
	profile := fs.String("profile", "", "cf auth profile name (cf auth create <name>)")
	account := fs.String("account", "", "Cloudflare account id (if the profile sees several)")
	id := fs.String("id", "", "explicit id (default: slug of name)")
	var zones, scope multi
	fs.Var(&zones, "zone", "zone to pull (repeatable; default all)")
	fs.Var(&scope, "scope", "extra in-scope host/IP (repeatable)")
	var edge multi
	fs.Var(&edge, "edge-prefix", "customer CIDR served by Cloudflare (BYOIP / Magic Transit / Spectrum), treated as edge (repeatable)")
	notes := fs.String("notes", "", "notes")
	use := fs.Bool("use", false, "make this the active customer")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errors.New("usage: customer add <name> --profile <cf-profile> [--account ID] [--zone z ...] [--edge-prefix CIDR ...] [--use]")
	}
	cu := store.Customer{ID: *id, Name: strings.Join(pos, " "), CFProfile: *profile, AccountID: *account,
		Zones: []string(zones), Scope: []string(scope), Notes: *notes, EdgePrefixes: []string(edge)}
	saved, err := c.svc.Store.SaveCustomer(cu)
	if err != nil {
		return err
	}
	if *use {
		_ = c.svc.Store.SetActiveCustomer(saved.ID)
	}
	if c.json {
		c.emit(saved)
		return nil
	}
	fmt.Println("saved customer", bold(saved.ID))
	if *use {
		fmt.Println("active customer:", saved.ID)
	}
	return nil
}

func (c *cli) cf(args []string) error {
	sub := "status"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		st := c.svc.CFStatus(c.ctx)
		if c.json {
			c.emit(st)
			return nil
		}
		if !st.Installed {
			return errors.New(st.Error)
		}
		fmt.Printf("cf %s  %s\n", st.Version, dim(st.Path))
	case "profiles":
		ps, err := c.svc.CFProfiles(c.ctx)
		if err != nil {
			return err
		}
		if c.json {
			c.emit(ps)
			return nil
		}
		if len(ps) == 0 {
			fmt.Println(dim("no cf profiles — create one: cf auth create <name>"))
		}
		for _, p := range ps {
			fmt.Println("  " + p.Name)
		}
	case "accounts":
		fs := flag.NewFlagSet("cf accounts", flag.ContinueOnError)
		profile := fs.String("profile", "", "cf auth profile")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		prof := *profile
		if prof == "" && len(pos) > 0 {
			prof = pos[0]
		}
		as, err := c.svc.CFAccounts(c.ctx, prof)
		if err != nil {
			return err
		}
		if c.json {
			c.emit(as)
			return nil
		}
		for _, a := range as {
			fmt.Printf("  %-34s %s\n", a.ID, a.Name)
		}
	case "get":
		// Everything after an optional leading "--customer <id>" is passed to
		// cf verbatim, so zone flags like --zone reach the CLI, not our parser.
		id := ""
		for len(args) >= 2 && (args[0] == "--customer" || args[0] == "-customer") {
			id, args = args[1], args[2:]
		}
		if id == "" {
			id = c.svc.Store.ActiveCustomer()
		}
		if id == "" {
			return errors.New("set an active customer or pass --customer <id> before the cf args")
		}
		rest := args
		if len(rest) == 0 {
			return errors.New("usage: cf get [--customer id] <cf args...>  e.g. cf get zones list")
		}
		dr, out, err := c.svc.CFGet(c.ctx, id, rest)
		if err != nil {
			return err
		}
		if c.json {
			c.emit(map[string]any{"request": dr, "result": json.RawMessage(out)})
			return nil
		}
		os.Stdout.Write(out)
		if len(out) > 0 && out[len(out)-1] != '\n' {
			fmt.Println()
		}
	case "ips":
		return c.cfIPs(args)
	case "ray": // one Ray ID, or a batch (cf_incident.go)
		return c.cfRay(args)
	case "changes":
		return c.cfChanges(args)
	case "trace-request", "simulate":
		return c.cfTraceRequest(args)
	default:
		return fmt.Errorf("unknown cf subcommand %q", sub)
	}
	return nil
}

func printRay(r *cfcli.RayResult) {
	r = termSafe(r) // logs carry visitor-controlled text (user agent, path)
	head := bold("Ray " + r.RayID)
	if r.Colo != "" {
		head += dim(" · " + r.Colo + " " + r.ColoName)
	}
	if r.Zone.Name != "" || r.Zone.ID != "" {
		head += dim(" · zone " + firstNonBlank(r.Zone.Name, r.Zone.ID))
		if r.Zone.Plan != "" {
			head += dim(" (" + r.Zone.Plan + ")")
		}
	}
	fmt.Println(head)
	v := r.Verdict
	fmt.Println("\n  " + levelColor(v.Level, bold(v.Title)))
	if v.Detail != "" {
		fmt.Println("  " + v.Detail)
	}
	if r.Error != "" {
		return
	}
	printFlags(r.Flags)
	if q := r.Request; q != nil {
		fmt.Println(dim("\nrequest"))
		kv("time", q.Time)
		kv("request", strings.TrimSpace(q.Method+" "+q.Host+q.Path+query(q.Query)))
		if q.EdgeStatus != 0 {
			st := statusColor(q.EdgeStatus) + dim(" edge")
			if q.OriginStatus != nil {
				if *q.OriginStatus == 0 {
					st += dim(" · origin not contacted")
				} else {
					st += " · " + statusColor(*q.OriginStatus) + dim(" origin")
				}
			}
			kv("status", st)
		}
		kv("security", strings.TrimSpace(q.SecurityAction+" "+q.SecuritySource))
		kv("rule", strings.TrimSpace(q.RuleID+" "+q.RuleDescription))
		kv("client", strings.TrimSpace(strings.Join(nonBlank(q.ClientIP, q.ClientCountry, asn(q.ClientASN)), " · ")))
		kv("user agent", q.UserAgent)
		kv("colo", q.Colo)
		kv("cache", q.CacheStatus)
		kv("bot score", q.BotScore)
		kv("waf score", q.WAFAttackScore)
		kv("origin", strings.TrimSpace(strings.Join(nonBlank(q.OriginIP, ms(q.OriginMs)), " · ")))
		kv("source", q.RequestSource)
		kv("edge pathing", q.EdgePathing)
	}
	if len(r.Events) > 0 {
		fmt.Println(dim("\nsecurity events"))
		for _, e := range r.Events {
			fmt.Printf("  %s %s %s %s\n", levelColor(eventLevel(e.Action), e.Action), e.SourceName, dim(e.RuleID), e.Description)
		}
	}
	printRules := func(title string, rules []cfcli.RayRule) {
		if len(rules) == 0 {
			return
		}
		fmt.Println(dim("\n" + title))
		for _, ru := range rules {
			fmt.Printf("  %s %s %s\n", bold(firstNonBlank(ru.Description, ru.ID)), dim(ru.Action), dim(strings.TrimSpace(ru.Ruleset+" "+ru.Phase)))
			if ru.Expression != "" {
				fmt.Println("    " + ru.Expression)
			}
			if len(ru.Mentions) > 0 {
				fmt.Println("    " + cyan("mentions "+strings.Join(ru.Mentions, ", ")))
			}
		}
	}
	printRules("rules", r.Rules)
	printRules("candidate rules", r.Candidates)
	if len(r.Settings) > 0 {
		var keys []string
		for k := range r.Settings {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, k+"="+r.Settings[k])
		}
		fmt.Println(dim("\nzone settings"))
		fmt.Println("  " + strings.Join(parts, "  "))
	}
	printRayIncident(r) // simulation + recent changes (cf_incident.go)
	fmt.Println(dim("\nsources"))
	for _, s := range r.Sources {
		mark := dim("·")
		switch s.Status {
		case "found":
			mark = green("✓")
		case "error":
			mark = red("✗")
		case "unavailable", "skipped":
			mark = yellow("–")
		}
		fmt.Printf("  %s %-34s %s %s\n", mark, s.Name, s.Status, dim(s.Detail))
		if s.Hint != "" && s.Status != "found" {
			fmt.Println("      " + dim(s.Hint))
		}
	}
	for _, n := range r.Notes {
		fmt.Println(yellow("\n! ") + n)
	}
	if r.DashboardURL != "" {
		fmt.Println(dim("\nSecurity Events: ") + r.DashboardURL)
	}
}

// termSafe returns a copy of r with control characters removed from every
// string, so escape sequences in logged request data can't drive the
// terminal.
func termSafe(r *cfcli.RayResult) *cfcli.RayResult {
	b, err := json.Marshal(r)
	if err != nil {
		return r
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return r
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
	b, err = json.Marshal(walk(v))
	if err != nil {
		return r
	}
	var out cfcli.RayResult
	if json.Unmarshal(b, &out) != nil {
		return r
	}
	return &out
}

func stripControl(s string) string {
	return strings.Map(func(c rune) rune {
		if (c < 0x20 && c != '\t') || (c >= 0x7f && c <= 0x9f) {
			return -1
		}
		return c
	}, s)
}

func eventLevel(action string) string {
	switch strings.ToLower(action) {
	case "block", "connectionclose":
		return "bad"
	case "log", "allow", "skip":
		return "info"
	}
	return "warn"
}

func query(q string) string {
	if q == "" || strings.HasPrefix(q, "?") {
		return q
	}
	return "?" + q
}

func asn(s string) string {
	if s == "" {
		return ""
	}
	return "AS" + s
}

func ms(s string) string {
	if s == "" || s == "0" {
		return ""
	}
	return s + "ms"
}

func nonBlank(v ...string) []string {
	var out []string
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstNonBlank(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
