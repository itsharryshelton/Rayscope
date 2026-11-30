// Package cfcli drives Cloudflare's `cf` CLI (npm package "cf") to read a
// customer's account: zones, DNS records and security-relevant settings.
//
// Rayscope stores no Cloudflare credentials. Each customer names a cf auth
// profile (`cf auth create <name>`) and every call passes --profile, runs in a
// per-customer working directory (so cf's per-project account cache and any
// stray .env file can't leak between customers) and is read-only: typed calls
// only issue GETs, and the generic passthrough refuses anything that a
// --dry-run doesn't show to be a GET against api.cloudflare.com.
//
// Two narrow exceptions send a POST because the API takes its input as a
// request body, and neither changes anything: verifiedQuery (ray.go: fixed
// Analytics SQL / Log Explorer query templates) and verifiedTrace
// (tracer.go: Cloudflare's request tracer, which simulates a request against
// the zone's current rules, always with skip_response so nothing reaches the
// origin; Cloudflare classes it as Request Tracer Read). Both build the body
// from validated templates or typed fields only, and both refuse to run
// unless a --dry-run shows a POST to exactly the expected endpoint.
package cfcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/itsharryshelton/rayscope/internal/procutil"
)

// Runner runs the cf CLI.
type Runner struct {
	Node   string `json:"node,omitempty"`   // node executable, when running the JS entry directly
	Script string `json:"script,omitempty"` // cf's bin/cf entry point
	Exe    string `json:"exe,omitempty"`    // fallback: an executable or npm shim
}

// ErrNotInstalled is returned when the cf CLI can't be found.
var ErrNotInstalled = errors.New("cf CLI not found: install it with `npm install -g cf` (Node.js 22.18+), then `cf auth create <profile>` per customer")

// Find locates the cf CLI. RAYSCOPE_CF may point at the cf entry script or an
// executable. Otherwise `cloudflare` (the unambiguous alias) and then `cf` are
// looked up on PATH, plus npm's default global prefix on Windows. Running the
// JS entry through node avoids cmd.exe argument parsing of npm .cmd shims and
// lets cancellation kill the real process.
func Find() (*Runner, error) {
	node, _ := exec.LookPath("node")
	if p := os.Getenv("RAYSCOPE_CF"); p != "" {
		if isScript(p) {
			if node == "" {
				return nil, errors.New("RAYSCOPE_CF points at a script but node is not on PATH")
			}
			return &Runner{Node: node, Script: p}, nil
		}
		return &Runner{Exe: p}, nil
	}
	var cands []string
	for _, name := range []string{"cloudflare", "cf"} {
		if p, err := exec.LookPath(name); err == nil {
			cands = append(cands, p)
		}
	}
	if runtime.GOOS == "windows" {
		if ad := os.Getenv("APPDATA"); ad != "" {
			cands = append(cands, filepath.Join(ad, "npm", "cf.cmd"))
		}
	}
	for _, p := range cands {
		if s := scriptFor(p); s != "" && node != "" {
			return &Runner{Node: node, Script: s}, nil
		}
	}
	// No resolvable JS entry: use a shim, but only one that npm installed for
	// the cf package (a bare `cf` may be the Cloud Foundry CLI).
	for _, p := range cands {
		if strings.EqualFold(strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)), "cloudflare") {
			if _, err := os.Stat(p); err == nil {
				return &Runner{Exe: p}, nil
			}
		}
	}
	return nil, ErrNotInstalled
}

func isScript(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	return ext == "" || ext == ".js" || ext == ".mjs" || ext == ".cjs"
}

// scriptFor maps an npm shim (…/npm/cf.cmd, …/bin/cf symlink) to the cf
// package's bin/cf, checking package.json so other `cf` tools are ignored.
func scriptFor(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	dir := filepath.Dir(p)
	for _, c := range []string{
		filepath.Join(dir, "node_modules", "cf", "bin", "cf"),
		filepath.Join(dir, "..", "lib", "node_modules", "cf", "bin", "cf"),
		p,
	} {
		pkg := filepath.Join(filepath.Dir(filepath.Dir(c)), "package.json")
		b, err := os.ReadFile(pkg)
		if err != nil {
			continue
		}
		// cf 0.15's package.json has no author; its description ("The
		// Cloudflare CLI") and `cloudflare` bin alias identify it instead.
		var meta struct {
			Name        string            `json:"name"`
			Author      any               `json:"author"`
			Description string            `json:"description"`
			Bin         map[string]string `json:"bin"`
		}
		if json.Unmarshal(b, &meta) == nil && meta.Name == "cf" &&
			(strings.Contains(fmt.Sprint(meta.Author), "Cloudflare") || strings.Contains(meta.Description, "Cloudflare") || meta.Bin["cloudflare"] != "") {
			if _, err := os.Stat(c); err == nil {
				return filepath.Clean(c)
			}
		}
	}
	return ""
}

// Path describes what will be executed.
func (r *Runner) Path() string {
	if r.Script != "" {
		return r.Node + " " + r.Script
	}
	return r.Exe
}

// Options are per-call settings.
type Options struct {
	Profile   string        // cf auth profile; "" = cf's default resolution
	AccountID string        // sets CLOUDFLARE_ACCOUNT_ID
	Dir       string        // working directory (per customer)
	Timeout   time.Duration // default 60s
}

var (
	safeArg     = regexp.MustCompile(`^-{0,2}[A-Za-z0-9][A-Za-z0-9._:@/=,+-]*$`)
	safeProfile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hexID       = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

// ValidProfile reports whether a profile name is acceptable.
func ValidProfile(p string) bool { return p == "" || safeProfile.MatchString(p) }

// Run executes cf with args and returns stdout. Args are validated against a
// conservative character set (no shell metacharacters, spaces or quotes).
func (r *Runner) Run(ctx context.Context, o Options, args ...string) ([]byte, error) {
	for _, a := range args {
		if !safeArg.MatchString(a) {
			return nil, fmt.Errorf("refusing unsafe cf argument %q", a)
		}
	}
	return r.exec(ctx, o, args)
}

// exec runs cf without per-argument validation. Callers must have validated
// args themselves (Run does; the analytics queries in ray.go check their SQL
// against a narrower pattern).
func (r *Runner) exec(ctx context.Context, o Options, args []string) ([]byte, error) {
	if !ValidProfile(o.Profile) {
		return nil, fmt.Errorf("invalid cf profile name %q", o.Profile)
	}
	if o.AccountID != "" && !hexID.MatchString(o.AccountID) {
		return nil, fmt.Errorf("invalid account id %q (expected 32 hex characters)", o.AccountID)
	}
	if o.Profile != "" {
		args = append(append([]string{}, args...), "--profile", o.Profile)
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	var cmd *exec.Cmd
	if r.Script != "" {
		cmd = exec.CommandContext(ctx, r.Node, append([]string{r.Script}, args...)...)
	} else {
		cmd = exec.CommandContext(ctx, r.Exe, args...)
	}
	cmd.Env = env(o)
	if o.Dir != "" {
		if err := os.MkdirAll(o.Dir, 0o755); err == nil {
			cmd.Dir = o.Dir
		}
	}
	procutil.Hide(cmd)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("cf %s: timed out after %s", strings.Join(args, " "), o.Timeout)
	}
	if err != nil {
		msg := cleanErr(errb.String())
		if msg == "" {
			msg = cleanErr(out.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("cf %s: %s", commandWords(args), msg)
	}
	return out.Bytes(), nil
}

// env passes the parent environment minus Cloudflare credentials when a
// profile is named (CLOUDFLARE_API_TOKEN would otherwise take priority over
// --profile and silently act as a different customer).
func env(o Options) []string {
	drop := map[string]bool{"CLOUDFLARE_ACCOUNT_ID": true, "CLOUDFLARE_ZONE_ID": true, "FORCE_COLOR": true}
	if o.Profile != "" {
		for _, k := range []string{"CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY", "CLOUDFLARE_EMAIL", "CF_API_TOKEN", "CF_API_KEY", "CF_API_EMAIL"} {
			drop[k] = true
		}
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[strings.ToUpper(k)] {
			out = append(out, kv)
		}
	}
	out = append(out, "DO_NOT_TRACK=1", "NO_COLOR=1")
	if o.AccountID != "" {
		out = append(out, "CLOUDFLARE_ACCOUNT_ID="+o.AccountID)
	}
	return out
}

func commandWords(args []string) string {
	var w []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			break
		}
		w = append(w, a)
	}
	return strings.Join(w, " ")
}

// cleanErr reduces cf's stderr to the error itself. cf frames errors in a box
// ("┌ Error" or "┌ APIError", "│ …" lines, "└"), but an unknown subcommand
// prints the whole usage text first, and on Windows node can append a libuv
// assertion after the box. When a box is present only its contents are kept;
// a bare usage dump becomes a one-line note. Hints ("→ …") are dropped.
func cleanErr(s string) string {
	var boxed, plain []string
	inBox, usage := false, false
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "┌"): // box title, e.g. "┌ Error"
			inBox = true
			continue
		case strings.HasPrefix(l, "└"):
			inBox = false
			continue
		case l == "Commands" || l == "Global flags":
			usage = true
		}
		l = strings.TrimSpace(strings.TrimLeft(l, "│─ "))
		if l == "" || l == "Error" || strings.HasPrefix(l, "→") {
			continue
		}
		if inBox {
			boxed = append(boxed, l)
		} else {
			plain = append(plain, l)
		}
	}
	switch {
	case len(boxed) > 0:
		return clip(strings.Join(boxed, " "), 600)
	case usage && len(plain) > 0:
		return clip("unknown or incomplete command (cf printed usage for `"+plain[0]+"`)", 600)
	}
	return clip(strings.Join(plain, " "), 600)
}

// Version returns the cf version, e.g. "1.0.0-beta.27".
func (r *Runner) Version(ctx context.Context) string {
	b, err := r.Run(ctx, Options{Timeout: 20 * time.Second}, "--version")
	if err != nil {
		return ""
	}
	return parseVersion(string(b))
}

var semver = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)`)

// parseVersion extracts the version from `cf --version`, which is a bare
// version in cf 1.0 but a banner ("🍊☁️  cf · v0.15.0" plus a rule) in 0.15.
func parseVersion(s string) string {
	if m := semver.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	first, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return clip(first, 40)
}

// Profile is one cf auth profile. cf's output shape is not documented, so the
// raw object is kept alongside the extracted name.
type Profile struct {
	Name string         `json:"name"`
	Raw  map[string]any `json:"raw,omitempty"`
}

// Profiles lists cf auth profiles.
func (r *Runner) Profiles(ctx context.Context) ([]Profile, error) {
	b, err := r.Run(ctx, Options{Timeout: 20 * time.Second}, "auth", "list")
	if err != nil {
		return nil, err
	}
	var raw []any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("cf auth list: unexpected output: %s", clip(string(b), 200))
	}
	out := []Profile{}
	for _, it := range raw {
		switch v := it.(type) {
		case string:
			out = append(out, Profile{Name: v})
		case map[string]any:
			p := Profile{Raw: v}
			for _, k := range []string{"name", "profile", "id"} {
				if s, ok := v[k].(string); ok && s != "" {
					p.Name = s
					break
				}
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// WhoAmI returns `cf auth whoami` for a profile.
func (r *Runner) WhoAmI(ctx context.Context, profile string) (map[string]any, error) {
	b, err := r.Run(ctx, Options{Profile: profile, Timeout: 30 * time.Second}, "auth", "whoami")
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("cf auth whoami: unexpected output: %s", clip(string(b), 200))
	}
	return m, nil
}

// Account is a Cloudflare account visible to a profile.
type Account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// Accounts lists the accounts a profile can access.
func (r *Runner) Accounts(ctx context.Context, o Options) ([]Account, error) {
	var all []Account
	for page := 1; page <= 20; page++ {
		var batch []Account
		if err := r.getJSON(ctx, o, &batch, "accounts", "list", "--per-page", "50", "--page", fmt.Sprint(page)); err != nil {
			return all, err
		}
		all = append(all, batch...)
		if len(batch) < 50 {
			break
		}
	}
	return all, nil
}

func (r *Runner) getJSON(ctx context.Context, o Options, out any, args ...string) error {
	b, err := r.Run(ctx, o, args...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("cf %s: unexpected output (%v): %s", commandWords(args), err, clip(string(b), 200))
	}
	return nil
}

// Get runs an arbitrary cf command after proving it read-only: a --dry-run
// must show a GET to api.cloudflare.com. The profile, account and working
// directory come from o; args may not override them.
func (r *Runner) Get(ctx context.Context, o Options, args []string) (json.RawMessage, *DryRun, error) {
	if len(args) == 0 {
		return nil, nil, errors.New("no cf command given")
	}
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		switch strings.ToLower(name) {
		case "--profile", "--body", "--force", "-f", "--local", "--persist-to", "--mode", "-m", "--temporary-account", "--dry-run", "--yes", "-y":
			return nil, nil, fmt.Errorf("flag %s is not allowed in read-only cf calls", name)
		}
	}
	switch strings.ToLower(args[0]) {
	case "auth", "cli", "deploy", "dev", "build", "init", "complete", "docs", "login", "logout":
		return nil, nil, fmt.Errorf("cf %s is not an API read", args[0])
	}
	b, err := r.Run(ctx, o, append(append([]string{}, args...), "--dry-run")...)
	if err != nil {
		return nil, nil, err
	}
	var dr DryRun
	if err := json.Unmarshal(b, &dr); err != nil || dr.Method == "" {
		return nil, nil, fmt.Errorf("cf %s: could not verify the command is read-only (no dry-run request shown)", commandWords(args))
	}
	if !strings.EqualFold(dr.Method, "GET") || !strings.HasPrefix(dr.URL, "https://api.cloudflare.com/") {
		return nil, &dr, fmt.Errorf("refusing cf %s: it sends %s %s (only GET reads are allowed)", commandWords(args), dr.Method, dr.URL)
	}
	out, err := r.Run(ctx, o, args...)
	if err != nil {
		return nil, &dr, err
	}
	out = bytes.TrimSpace(out)
	if !json.Valid(out) {
		s, _ := json.Marshal(string(out))
		out = s
	}
	return out, &dr, nil
}

// DryRun is cf's --dry-run description of an API call.
type DryRun struct {
	Command string         `json:"command"`
	Method  string         `json:"method"`
	URL     string         `json:"url"`
	Query   map[string]any `json:"query,omitempty"`
}

// verifiedQuery runs a fixed analytics/log query command that cf sends as a
// POST only because the SQL travels in the request body. A --dry-run must show
// exactly that POST to an allowed query endpoint before the real call is made.
// This is not a general escape hatch: Get stays GET-only, and callers pass
// SQL built from templates in this package.
func (r *Runner) verifiedQuery(ctx context.Context, o Options, args []string, allowed *regexp.Regexp) ([]byte, error) {
	b, err := r.exec(ctx, o, append(append([]string{}, args...), "--dry-run"))
	if err != nil {
		return nil, err
	}
	var dr DryRun
	if err := json.Unmarshal(b, &dr); err != nil || dr.Method == "" {
		return nil, fmt.Errorf("cf %s: could not verify the request (no dry-run shown)", commandWords(args))
	}
	if !strings.EqualFold(dr.Method, "POST") || !allowed.MatchString(dr.URL) {
		return nil, fmt.Errorf("refusing cf %s: it sends %s %s, not a read-only query", commandWords(args), dr.Method, dr.URL)
	}
	return r.exec(ctx, o, args)
}

// clip trims s to at most n bytes without splitting a UTF-8 character.
func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
