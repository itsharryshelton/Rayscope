// Command rayscope-cli is the terminal and agent interface to Rayscope:
// the same probes as the desktop app, JSON output, and an MCP server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/frontend"
	"github.com/itsharryshelton/rayscope/internal/app"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
	"github.com/itsharryshelton/rayscope/internal/view"
)

const usage = `Rayscope CLI ` + service.Version + ` — HTTP / TLS / DNS / WAF testing

Usage: rayscope-cli <command> [flags] [args]

Commands:
  request <url>             HTTP request with header/CDN/block/TLS/timing analysis
  curl "<curl command>"     Parse and run a curl command
  tls <host[:port]>         TLS handshake + certificate inspection (--scan for versions/ciphers)
  dns <name>                DNS via system + DoH (Cloudflare, Google)
                            (--checks: delegation, DNSSEC, CAA, partial setup)
  dns takeover [host...]    Dangling CNAME / subdomain-takeover check (--from-customer)
  matrix <url>              403/WAF matrix across client profiles
  compare <url> --origin IP Edge (DNS) vs direct-to-origin comparison
  trace <host>              Cloudflare /cdn-cgi/trace
  cache <url>               Send N times and explain caching (-n 3, --bust, --resolve IP)
  expose <host>             Can the origin be reached directly, bypassing Cloudflare?
  diagnose <host>           Why 52x? Edge + direct origin checks, SSL/TLS mode prediction
  scan <target...>          nmap TCP port scan (connect scan, no admin)
  customer [list|show|use|add|rm|pull]  Engagement customers + Cloudflare pull (pull --full: rules, certs, LB, Tunnels…)
  customer audit|diff [id]  Config audit of the pulled snapshot / changes since the last pull
  cf [status|profiles|accounts|get|ray|changes|trace-request|ips] Cloudflare cf CLI helpers
                            (cf ray <ray-id>... --zone z: logs, analytics, block reason, recent changes;
                             cf changes --since 24h: account audit log; cf trace-request <url>: simulate through the rules)
                            (cf ips [--refresh]: Cloudflare's public IP ranges in use)
  history [list|show|note|delete|clear]
  suite [list|show|run|save|delete]
                            (suite run <id> --junit out.xml · suite watch <id> --every 5m [--until-fail])
  har <file.har>            Import a browser HAR export (secrets redacted): blocks, 52x, slow, Ray IDs
  report [flags]            Customer-facing report from history (origin IPs redacted)
                            (--customer c --since 7d | --ids a,b · --format md|html · -o file | --save)
  settings [keep-secrets on|off|redact-history]  History redaction (default: credentials redacted)
  presets                   List User-Agent presets
  serve [--port N]          Open the UI in your browser (127.0.0.1 only)
  mcp                       Run as an MCP server over stdio (for Claude Code)
  version

Global flags (any command): --json  machine-readable output   --no-save  don't record in history
Run 'rayscope-cli <command> -h' for command flags.
`

func main() {
	enableVT()
	args := os.Args[1:]
	jsonOut, noSave := false, false
	var rest []string
	for _, a := range args {
		switch a {
		case "--json", "-json":
			jsonOut = true
		case "--no-save", "-no-save":
			noSave = true
		default:
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 || rest[0] == "help" || rest[0] == "-h" || rest[0] == "--help" {
		fmt.Print(usage)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cmd, cargs := rest[0], rest[1:]
	if cmd == "mcp" {
		if err := runMCP(ctx); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "mcp:", err)
			os.Exit(1)
		}
		return
	}
	if cmd == "version" || cmd == "--version" {
		fmt.Println("rayscope-cli", service.Version)
		return
	}
	svc, err := service.New("cli")
	if err != nil {
		fail(err)
	}
	svc.NoSave = noSave
	c := &cli{svc: svc, json: jsonOut, ctx: ctx}
	switch cmd {
	case "request", "req", "get":
		err = c.request(cargs)
	case "curl":
		err = c.curl(cargs)
	case "tls", "ssl":
		err = c.tls(cargs)
	case "dns":
		err = c.dns(cargs)
	case "matrix", "waf", "403":
		err = c.matrix(cargs)
	case "compare":
		err = c.compare(cargs)
	case "trace":
		err = c.trace(cargs)
	case "cache":
		err = c.cache(cargs)
	case "expose", "exposure":
		err = c.expose(cargs)
	case "diagnose", "diag":
		err = c.diagnose(cargs)
	case "scan", "nmap":
		err = c.scan(cargs)
	case "customer", "customers", "cust":
		err = c.customer(cargs)
	case "cf":
		err = c.cf(cargs)
	case "history", "hist":
		err = c.history(cargs)
	case "suite", "suites":
		err = c.suite(cargs)
	case "settings":
		err = c.settings(cargs)
	case "har":
		err = c.har(cargs)
	case "report", "reports":
		err = c.report(cargs)
	case "presets":
		err = c.presets()
	case "serve", "ui":
		err = c.serve(cargs)
	default:
		if strings.Contains(cmd, ".") || strings.Contains(cmd, "://") {
			err = c.request(rest) // bare URL
		} else {
			fmt.Fprint(os.Stderr, usage)
			err = fmt.Errorf("unknown command %q", cmd)
		}
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

type cli struct {
	svc  *service.Service
	json bool
	ctx  context.Context
}

func (c *cli) emit(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// parse parses flags allowing positionals anywhere.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ", ") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type reqFlags struct {
	method, data, ua, resolve, sni, httpv, proxy, cert, key string
	tlsProfile                                              string
	headers                                                 multi
	follow, insecure, verbose, full                         bool
	timeout, bodyChars                                      int
}

func (r *reqFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&r.method, "X", "", "HTTP method")
	fs.Var(&r.headers, "H", "header 'Name: value' (repeatable)")
	fs.StringVar(&r.data, "d", "", "request body")
	fs.StringVar(&r.ua, "A", "", "User-Agent preset key or raw UA (see 'presets')")
	fs.StringVar(&r.resolve, "resolve", "", "connect to this IP instead of DNS (origin/edge pinning)")
	fs.StringVar(&r.sni, "sni", "", "override TLS SNI")
	fs.StringVar(&r.httpv, "http", "auto", "HTTP version: auto, 1.1, 2, 3 (HTTP/3 over QUIC)")
	fs.StringVar(&r.tlsProfile, "tls-profile", "", "TLS fingerprint: go (default), chrome, firefox, safari, ios, edge (browser profiles: active customer's zones only; matrix takes a comma list)")
	fs.BoolVar(&r.follow, "L", false, "follow redirects")
	fs.BoolVar(&r.insecure, "k", false, "skip TLS verification")
	fs.IntVar(&r.timeout, "timeout", 20000, "timeout per hop (ms)")
	fs.StringVar(&r.proxy, "proxy", "", "proxy URL")
	fs.StringVar(&r.cert, "cert", "", "client certificate PEM (mTLS)")
	fs.StringVar(&r.key, "key", "", "client key PEM (mTLS)")
	fs.BoolVar(&r.verbose, "v", false, "show request headers and timings detail")
	fs.IntVar(&r.bodyChars, "body", 800, "body characters to print (0 = none)")
	fs.BoolVar(&r.full, "full", false, "with --json: emit the full raw result instead of the compact view")
}

func (r *reqFlags) spec(url string) probe.RequestSpec {
	s := probe.RequestSpec{URL: url, Method: r.method, Body: r.data, ResolveIP: r.resolve, SNI: r.sni, HTTPVersion: r.httpv, TLSProfile: r.tlsProfile,
		FollowRedirects: r.follow, Insecure: r.insecure, TimeoutMs: r.timeout, Proxy: r.proxy, ClientCert: r.cert, ClientKey: r.key}
	for _, h := range r.headers {
		n, v, _ := strings.Cut(h, ":")
		s.Headers = append(s.Headers, probe.Header{Name: strings.TrimSpace(n), Value: strings.TrimSpace(v)})
	}
	if r.ua != "" {
		p := probe.FindUAPreset(r.ua)
		s.Headers = append(s.Headers, probe.Header{Name: "User-Agent", Value: p.UserAgent})
		s.Headers = append(s.Headers, p.Headers...)
	}
	if s.Body != "" && s.Method == "" {
		s.Method = "POST"
	}
	return s
}

func (c *cli) request(args []string) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	var rf reqFlags
	rf.register(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: request <url> [flags]")
	}
	run := c.svc.Request(c.ctx, rf.spec(pos[0]))
	return c.outRequest(run, nil, rf)
}

func (c *cli) outRequest(run *service.RequestRun, warnings []string, rf reqFlags) error {
	if c.json {
		if rf.full {
			c.emit(run)
		} else {
			bc := rf.bodyChars
			if bc == 0 {
				bc = -1
			}
			c.emit(map[string]any{"warnings": warnings, "result": view.RequestOf(run.HistoryID, run.Result, view.Options{BodyChars: bc, RequestHeaders: true})})
		}
	} else {
		for _, w := range warnings {
			fmt.Println(yellow("! " + w))
		}
		printRequest(run, rf.verbose, rf.bodyChars)
	}
	if run.Result.Error != "" && run.Result.Final() == nil {
		os.Exit(2)
	}
	return nil
}

func (c *cli) curl(args []string) error {
	fs := flag.NewFlagSet("curl", flag.ContinueOnError)
	var rf reqFlags
	fs.BoolVar(&rf.verbose, "v", false, "verbose")
	fs.IntVar(&rf.bodyChars, "body", 800, "body characters to print")
	fs.BoolVar(&rf.full, "full", false, "full raw JSON")
	// everything after "curl" is the command; allow either one quoted arg or many
	var cmdArgs []string
	for _, a := range args {
		switch a {
		case "--full":
			rf.full = true
		default:
			cmdArgs = append(cmdArgs, a)
		}
	}
	if len(cmdArgs) == 0 {
		b, _ := io.ReadAll(os.Stdin)
		cmdArgs = []string{string(b)}
	}
	cmd := strings.Join(cmdArgs, " ")
	if len(cmdArgs) > 1 {
		quoted := make([]string, len(cmdArgs))
		for i, a := range cmdArgs {
			if strings.ContainsAny(a, " \t'\"") {
				a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
			}
			quoted[i] = a
		}
		cmd = strings.Join(quoted, " ")
	}
	run, warns, err := c.svc.RunCurl(c.ctx, cmd)
	if err != nil {
		return err
	}
	return c.outRequest(run, warns, rf)
}

func (c *cli) tls(args []string) error {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	var spec probe.TLSSpec
	scan := fs.Bool("scan", false, "scan versions, groups and ciphers")
	fs.StringVar(&spec.SNI, "sni", "", "SNI to send")
	fs.StringVar(&spec.ResolveIP, "resolve", "", "connect to this IP")
	fs.IntVar(&spec.Port, "port", 0, "port (default 443)")
	pem := fs.Bool("pem", false, "print PEM of the chain")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: tls <host[:port]> [--scan]")
	}
	spec.Host = pos[0]
	spec.ScanVersions, spec.ScanCiphers = *scan, *scan
	run := c.svc.TLS(c.ctx, spec)
	if c.json {
		if !*pem && run.Result.Negotiated != nil {
			for i := range run.Result.Negotiated.Chain {
				run.Result.Negotiated.Chain[i].PEM = ""
			}
		}
		c.emit(run)
		return nil
	}
	printTLS(run, *pem)
	return nil
}

func (c *cli) dns(args []string) error {
	if len(args) > 0 && args[0] == "takeover" {
		return c.dnsTakeover(args[1:])
	}
	fs := flag.NewFlagSet("dns", flag.ContinueOnError)
	types := fs.String("t", "", "comma-separated types (default A,AAAA,CNAME,NS,HTTPS)")
	resolvers := fs.String("r", "", "resolvers: system,cloudflare,google,quad9,authoritative,cloudflare-doh,google-doh or any IP/NS host (default system,cloudflare)")
	checks := fs.Bool("checks", false, "Cloudflare checks: delegation + lame NS, DNSSEC chain, CAA vs Cloudflare's CAs, partial setup")
	ns := fs.String("ns", "", "with --checks: Cloudflare-assigned nameservers to compare (default: from the active customer's pull)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: dns <name> [-t A,AAAA] [-r system,cloudflare,google] [--checks]  |  dns takeover [host...] [--from-customer]")
	}
	run := c.svc.DNS(c.ctx, probe.DNSSpec{Name: pos[0], Types: splitList(*types), Resolvers: splitList(*resolvers), Checks: *checks, ExpectedNS: splitList(*ns)})
	if c.json {
		c.emit(run)
		return nil
	}
	printDNS(run)
	return nil
}

func (c *cli) matrix(args []string) error {
	fs := flag.NewFlagSet("matrix", flag.ContinueOnError)
	var rf reqFlags
	rf.register(fs)
	uas := fs.String("uas", "", "comma-separated UA presets (default curl,chrome,chrome-full,googlebot,python,empty; 'all' for every preset)")
	methods := fs.String("methods", "", "comma-separated methods (default GET)")
	versions := fs.String("versions", "", "comma-separated HTTP versions: auto,1.1,2,3")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: matrix <url> [--uas curl,chrome] [--methods GET,HEAD] [--versions 1.1,2] [--tls-profile go,chrome]")
	}
	ul := splitList(*uas)
	if len(ul) == 1 && ul[0] == "all" {
		ul = nil
		for _, p := range probe.UAPresets {
			ul = append(ul, p.Key)
		}
	}
	base := rf.spec(pos[0])
	base.TLSProfile = "" // --tls-profile is the matrix's TLS dimension
	run := c.svc.Matrix(c.ctx, probe.MatrixSpec{Base: base, UserAgents: ul, Methods: splitList(*methods), HTTPVersions: splitList(*versions), TLSProfiles: splitList(rf.tlsProfile)})
	if c.json {
		c.emit(view.MatrixOf(run.HistoryID, run.Result))
		return nil
	}
	printMatrix(run)
	return nil
}

func (c *cli) compare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	var rf reqFlags
	rf.register(fs)
	origin := fs.String("origin", "", "origin IP (required)")
	verifyOrigin := fs.Bool("verify-origin", false, "verify the origin certificate (default: skip, origins often use Origin CA)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *origin == "" {
		return errors.New("usage: compare <url> --origin <ip>")
	}
	run := c.svc.Compare(c.ctx, probe.EdgeVsOrigin(rf.spec(pos[0]), *origin, !*verifyOrigin))
	if c.json {
		c.emit(view.CompareOf(run.HistoryID, run.Result))
		return nil
	}
	printCompare(run)
	return nil
}

func (c *cli) trace(args []string) error {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	resolve := fs.String("resolve", "", "pin to edge IP")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: trace <host>")
	}
	run := c.svc.Trace(c.ctx, probe.TraceSpec{Host: pos[0], ResolveIP: *resolve})
	if c.json {
		c.emit(run)
		return nil
	}
	printTrace(run)
	return nil
}

func (c *cli) history(args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	st := c.svc.Store
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("history list", flag.ContinueOnError)
		limit := fs.Int("n", 25, "number of entries")
		kind := fs.String("kind", "", "filter by kind")
		q := fs.String("q", "", "search text")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		es, err := st.List(store.ListOptions{Limit: *limit, Kind: *kind, Query: *q})
		if err != nil {
			return err
		}
		if c.json {
			c.emit(es)
			return nil
		}
		printHistory(es)
	case "show", "get":
		if len(args) < 1 {
			return errors.New("usage: history show <id>")
		}
		e, err := st.Get(args[0])
		if err != nil {
			return err
		}
		if c.json {
			c.emit(historyView(e, 2000))
			return nil
		}
		printEntry(e)
	case "note", "annotate":
		if len(args) < 2 {
			return errors.New("usage: history note <id> <text>")
		}
		e, err := st.Annotate(args[0], "cli", strings.Join(args[1:], " "))
		if err != nil {
			return err
		}
		fmt.Println("noted", e.ID)
	case "delete", "rm":
		if len(args) < 1 {
			return errors.New("usage: history delete <id>")
		}
		return st.Delete(args[0])
	case "clear":
		return st.Clear()
	default:
		return fmt.Errorf("unknown history subcommand %q", sub)
	}
	return nil
}

func (c *cli) suite(args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	st := c.svc.Store
	switch sub {
	case "list", "ls":
		l, err := st.ListSuites()
		if err != nil {
			return err
		}
		if c.json {
			c.emit(l)
			return nil
		}
		if len(l) == 0 {
			fmt.Println(dim("no suites in " + st.Dir + string(os.PathSeparator) + "suites"))
		}
		for _, s := range l {
			fmt.Printf("%-28s %-40s %3d tests  %s\n", bold(s.ID), s.Name, s.Tests, dim(s.CreatedBy))
		}
	case "show":
		if len(args) < 1 {
			return errors.New("usage: suite show <id>")
		}
		s, err := st.GetSuite(args[0])
		if err != nil {
			return err
		}
		c.emit(s)
	case "run":
		return c.suiteRun(args) // suite_ci.go: --junit
	case "watch":
		return c.suiteWatch(args)
	case "save", "import":
		if len(args) < 1 {
			return errors.New("usage: suite save <file.json>")
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		var su suite.Suite
		if err := json.Unmarshal(b, &su); err != nil {
			return err
		}
		saved, err := st.SaveSuite(su, "cli")
		if err != nil {
			return err
		}
		fmt.Println("saved suite", saved.ID, "with", len(saved.Tests), "tests")
	case "delete", "rm":
		if len(args) < 1 {
			return errors.New("usage: suite delete <id>")
		}
		return st.DeleteSuite(args[0])
	default:
		return fmt.Errorf("unknown suite subcommand %q", sub)
	}
	return nil
}

func (c *cli) presets() error {
	if c.json {
		c.emit(probe.UAPresets)
		return nil
	}
	for _, p := range probe.UAPresets {
		ua := p.UserAgent
		if ua == "" {
			ua = "(no User-Agent header)"
		}
		extra := ""
		if len(p.Headers) > 0 {
			extra = dim(fmt.Sprintf(" +%d headers", len(p.Headers)))
		}
		fmt.Printf("%-12s %s%s\n", bold(p.Key), ua, extra)
	}
	printTLSProfiles()
	return nil
}

func (c *cli) serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", 0, "port (default random)")
	noOpen := fs.Bool("no-open", false, "don't open a browser")
	assetDir := fs.String("assets", "", "serve UI files from this directory instead of the embedded copy (UI development)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	a, err := app.New("app")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(*port))
	if err != nil {
		return err
	}
	assets := frontend.Dist()
	if *assetDir != "" {
		assets = os.DirFS(*assetDir) // live-edit the UI without rebuilding
	}
	b := app.NewBridge(a, assets)
	url := "http://" + ln.Addr().String() + "/"
	fmt.Println("Rayscope UI on", url, "(Ctrl+C to stop)")
	if !*noOpen {
		openBrowser(url)
	}
	srv := &http.Server{Handler: b, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-c.ctx.Done(); _ = srv.Close() }()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func openBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
