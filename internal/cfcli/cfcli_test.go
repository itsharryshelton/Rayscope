package cfcli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain lets the test binary stand in for the cf CLI: run with
// RAYSCOPE_FAKE_CF=1 it answers the commands Pull issues the way cf
// 1.0.0-beta.27 does (RAYSCOPE_FAKE_CF_VERSION=0.15 for cf 0.15, "none" for
// a cf that has no Authenticated Origin Pulls command).
func TestMain(m *testing.M) {
	if os.Getenv("RAYSCOPE_FAKE_CF") == "1" {
		os.Exit(fakeCF(os.Args[1:]))
	}
	os.Exit(m.Run())
}

const fakeZoneID = "0123456789abcdef0123456789abcdef"

// cfUsageError mimics (abridged) what cf writes to stderr for an unknown
// subcommand: the parent's usage, the error box, then sometimes a libuv
// assertion from node shutting down on Windows.
func cfUsageError(parent string, unknown []string) string {
	return parent + "\n\nCommands\n  " + parent + " analyze              Operations for analyze\n\n" +
		"Global flags\n  -z, --zone        Zone ID or domain name (overrides CLOUDFLARE_ZONE_ID)\n  -h, --help        Show help                                          [boolean]\n\n" +
		"┌ Error\n│ Unknown commands: " + strings.Join(unknown, ", ") + "\n└\n" +
		"Assertion failed: !(handle->flags & UV_HANDLE_CLOSING), file src\\win\\async.c, line 76\n"
}

func fakeCF(args []string) int {
	version := os.Getenv("RAYSCOPE_FAKE_CF_VERSION")
	aopCmd := "ssl origin-tls-client-auth settings get"
	switch version {
	case "0.15":
		aopCmd = "origin-tls-client-auth settings get"
	case "none":
		aopCmd = ""
	}
	flag := func(name string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	words := commandWords(args)
	switch {
	case words == "": // --version
		if version == "0.15" {
			fmt.Print("🍊☁️  cf · v0.15.0\n────────────────\n")
		} else {
			fmt.Println("1.0.0-beta.27")
		}
	case words == "zones list":
		fmt.Printf(`[{"id":%q,"name":"example.com","status":"active","plan":{"name":"Free"}}]`, fakeZoneID)
	case words == "dns records list":
		fmt.Print(`[{"id":"r1","type":"A","name":"www.example.com","content":"203.0.113.10","proxied":true}]`)
	case words == "zones settings get security_level":
		fmt.Fprint(os.Stderr, "\n┌ APIError\n│ [9109] Unauthorized to access requested resource\n│ 403 Forbidden · HTTP /zones/x/settings/security_level\n└\n")
		return 1
	case strings.HasPrefix(words, "zones settings get "):
		fmt.Printf(`{"id":%q,"value":"on"}`, strings.TrimPrefix(words, "zones settings get "))
	case words == aopCmd:
		if flag("--zone") != fakeZoneID || flag("--profile") != "acme" {
			fmt.Fprintf(os.Stderr, "┌ Error\n│ bad flags %q\n└\n", args)
			return 1
		}
		fmt.Print(`{"enabled":true}`)
	default:
		if code, ok := fakeRayCF(args, words); ok {
			return code
		}
		if code, ok := fakeIncidentCF(args, words); ok {
			return code
		}
		w := strings.Fields(words)
		fmt.Fprint(os.Stderr, cfUsageError("cf "+w[0], w[1:]))
		return 1
	}
	return 0
}

func fakeRunner(t *testing.T, version string) *Runner {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("no test executable: %v", err)
	}
	t.Setenv("RAYSCOPE_FAKE_CF", "1")
	t.Setenv("RAYSCOPE_FAKE_CF_VERSION", version)
	return &Runner{Exe: exe}
}

func TestPullReadsAuthenticatedOriginPulls(t *testing.T) {
	for _, tc := range []struct{ fake, version string }{
		{"1.0", "1.0.0-beta.27"}, // cf ssl origin-tls-client-auth settings get
		{"0.15", "0.15.0"},       // falls back to cf origin-tls-client-auth settings get
	} {
		t.Run(tc.fake, func(t *testing.T) {
			r := fakeRunner(t, tc.fake)
			snap := r.Pull(context.Background(), PullSpec{Options: Options{Profile: "acme", Dir: t.TempDir()}, Settings: true})
			if len(snap.Errors) != 0 || len(snap.Zones) != 1 {
				t.Fatalf("zones=%d errors=%v", len(snap.Zones), snap.Errors)
			}
			if snap.CLIVersion != tc.version {
				t.Errorf("CLIVersion = %q, want %q", snap.CLIVersion, tc.version)
			}
			z := snap.Zones[0]
			if z.AOP == nil || !*z.AOP {
				t.Errorf("AOP = %v, want true (zone errors: %v)", z.AOP, z.Errors)
			}
			if len(z.Records) != 1 {
				t.Errorf("records = %d, want 1", len(z.Records))
			}
			for _, sid := range []string{"ssl", "min_tls_version", "always_use_https", "tls_1_3"} {
				if z.Settings[sid] != "on" {
					t.Errorf("settings[%s] = %q, want on", sid, z.Settings[sid])
				}
			}
			// One failing setting is recorded as a short error; the rest still load.
			want := "cf zones settings get security_level: [9109] Unauthorized to access requested resource 403 Forbidden · HTTP /zones/x/settings/security_level"
			if len(z.Errors) != 1 || z.Errors[0] != want {
				t.Errorf("zone errors = %q, want [%q]", z.Errors, want)
			}
		})
	}
}

func TestZoneAOPReportsNewestCommandError(t *testing.T) {
	r := fakeRunner(t, "none")
	aop, err := r.zoneAOP(context.Background(), Options{Profile: "acme", Dir: t.TempDir()}, fakeZoneID)
	want := "cf ssl origin-tls-client-auth settings get: Unknown commands: origin-tls-client-auth, settings, get"
	if aop != nil || err == nil || err.Error() != want {
		t.Errorf("zoneAOP = %v, %v; want nil, %q", aop, err, want)
	}
}

func TestRunUnknownCommandErrorIsShort(t *testing.T) {
	r := fakeRunner(t, "1.0")
	_, err := r.Run(context.Background(), Options{Dir: t.TempDir()}, "ssl", "no-such-thing", "get", "--zone", fakeZoneID)
	want := "cf ssl no-such-thing get: Unknown commands: no-such-thing, get"
	if err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.0.0-beta.27\n": "1.0.0-beta.27",
		"🍊☁️  cf · v0.15.0\n──────────\n": "0.15.0",
		"cf 2.3.4+build.5": "2.3.4+build.5",
		"weird\nsecond":    "weird",
	} {
		if got := parseVersion(in); got != want {
			t.Errorf("parseVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanErrUsageWithoutBox(t *testing.T) {
	got := cleanErr("cf ssl\n\nCommands\n  cf ssl analyze  Operations for analyze\n\nGlobal flags\n  -h, --help  Show help\n")
	if got != "unknown or incomplete command (cf printed usage for `cf ssl`)" {
		t.Errorf("got %q", got)
	}
}

func TestClipKeepsUTF8(t *testing.T) {
	if got := clip("a·b", 2); got != "a…" {
		t.Errorf("clip = %q, want %q", got, "a…")
	}
}

// cf 0.15's package.json had no author field; the shim must still resolve to
// bin/cf (run via node) rather than falling back to the .cmd shim.
func TestScriptForIdentifiesCloudflareCF(t *testing.T) {
	for _, tc := range []struct {
		pkg  string
		want bool
	}{
		{`{"name":"cf","description":"The Cloudflare CLI","bin":{"cf":"./bin/cf","cloudflare":"./bin/cf"}}`, true},
		{`{"name":"cf","author":"Cloudflare, Inc."}`, true},
		{`{"name":"cf","description":"something else","bin":{"cf":"./bin/cf"}}`, false},
		{`{"name":"cf"}`, false},
	} {
		dir := t.TempDir()
		pkgDir := filepath.Join(dir, "node_modules", "cf")
		if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			filepath.Join(pkgDir, "package.json"): tc.pkg,
			filepath.Join(pkgDir, "bin", "cf"):    "#!/usr/bin/env node\n",
			filepath.Join(dir, "cloudflare.cmd"):  "@echo off\n",
		} {
			if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got := scriptFor(filepath.Join(dir, "cloudflare.cmd"))
		if ok := strings.HasSuffix(got, filepath.Join("node_modules", "cf", "bin", "cf")); ok != tc.want {
			t.Errorf("scriptFor with %s = %q, want match=%v", tc.pkg, got, tc.want)
		}
	}
}

func TestCleanErr(t *testing.T) {
	in := "┌ Error\n│ No authentication token found.\n│\n│ Please set one.\n└\n→ hint: run cf auth login"
	got := cleanErr(in)
	if strings.Contains(got, "┌") || strings.Contains(got, "→") || strings.Contains(got, "Error\n") {
		t.Errorf("box/hint not stripped: %q", got)
	}
	if !strings.Contains(got, "No authentication token found.") {
		t.Errorf("message lost: %q", got)
	}
}

func TestRunRejectsUnsafeArgs(t *testing.T) {
	r := &Runner{Exe: "cf"} // never actually executed: validation fails first
	if _, err := r.Run(context.Background(), Options{}, "zones; rm -rf /"); err == nil {
		t.Error("expected unsafe-arg rejection")
	}
	if _, err := r.Run(context.Background(), Options{Profile: "bad name"}, "zones", "list"); err == nil {
		t.Error("expected invalid-profile rejection")
	}
	if _, err := r.Run(context.Background(), Options{AccountID: "nothex"}, "zones", "list"); err == nil {
		t.Error("expected invalid-account rejection")
	}
}

func TestValidProfile(t *testing.T) {
	for _, p := range []string{"", "acme", "acme-corp_1", "A.B"} {
		if !ValidProfile(p) {
			t.Errorf("ValidProfile(%q) = false", p)
		}
	}
	for _, p := range []string{"bad name", "a/b", "a;b", "-x"} {
		if ValidProfile(p) {
			t.Errorf("ValidProfile(%q) = true", p)
		}
	}
}

func TestEnvDropsCredentialsWithProfile(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "secret")
	t.Setenv("CLOUDFLARE_ACCOUNT_ID", "stale")
	e := env(Options{Profile: "acme", AccountID: "0123456789abcdef0123456789abcdef"})
	joined := strings.Join(e, "\n")
	if strings.Contains(joined, "CLOUDFLARE_API_TOKEN=secret") {
		t.Error("API token must be dropped when a profile is used")
	}
	if strings.Contains(joined, "CLOUDFLARE_ACCOUNT_ID=stale") {
		t.Error("inherited account id must be dropped")
	}
	if !strings.Contains(joined, "CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef") {
		t.Error("explicit account id should be set")
	}
	if !strings.Contains(joined, "DO_NOT_TRACK=1") {
		t.Error("telemetry opt-out missing")
	}
}

func TestGetRejectsWriteFlags(t *testing.T) {
	r := &Runner{Exe: "cf"}
	for _, args := range [][]string{
		{"dns", "records", "list", "--body", "{}"},
		{"auth", "login"},
		{"zones", "list", "--force"},
	} {
		if _, _, err := r.Get(context.Background(), Options{}, args); err == nil {
			t.Errorf("Get(%v) should be rejected before executing", args)
		}
	}
}

func TestSnapshotOriginCandidates(t *testing.T) {
	s := &Snapshot{Zones: []Zone{{Name: "example.com", Records: []Record{
		{Type: "A", Name: "www.example.com", Content: "203.0.113.10", Proxied: true},
		{Type: "A", Name: "www.example.com", Content: "104.16.1.1", Proxied: true}, // Cloudflare IP: skipped
		{Type: "A", Name: "direct.example.com", Content: "198.51.100.5", Proxied: false},
		{Type: "CNAME", Name: "cdn.example.com", Content: "x.example.net"},
	}}}}
	cands := s.OriginCandidates()
	if len(cands) != 2 {
		t.Fatalf("want 2 candidates, got %d: %+v", len(cands), cands)
	}
	if ips := s.AllOriginIPs(); len(ips) != 2 {
		t.Errorf("AllOriginIPs = %v, want 2 non-Cloudflare IPs", ips)
	}
	_, origins := s.Counts()
	if origins != 2 {
		t.Errorf("Counts origins = %d, want 2", origins)
	}
}
