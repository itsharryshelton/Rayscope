package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// TestMain lets the test binary stand in for the cf CLI (RAYSCOPE_CF points
// at it): with RAYSCOPE_FAKE_SVC_CF=1 it answers the commands the incident
// tools issue, for a free-plan zone example.com.
func TestMain(m *testing.M) {
	if os.Getenv("RAYSCOPE_FAKE_SVC_CF") == "1" {
		os.Exit(fakeSvcCF(os.Args[1:]))
	}
	os.Exit(m.Run())
}

const (
	svcZone = "0123456789abcdef0123456789abcdef"
	svcAcct = "abcdefabcdefabcdefabcdefabcdef01"
	svcRS   = "11111111111111111111111111111111"
	svcRule = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func fakeSvcCF(args []string) int {
	if lf := os.Getenv("RAYSCOPE_FAKE_LOG"); lf != "" {
		if f, err := os.OpenFile(lf, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintln(f, strings.Join(args, " "))
			f.Close()
		}
	}
	var words []string
	dry := false
	for _, a := range args {
		dry = dry || a == "--dry-run"
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			break
		}
		words = append(words, a)
	}
	w := strings.Join(words, " ")
	flag := func(name string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	denied := func() int {
		fmt.Fprint(os.Stderr, "┌ APIError\n│ 403 Forbidden\n└\n")
		return 1
	}
	zone := fmt.Sprintf(`{"id":%q,"name":"example.com","plan":{"name":"Free Website"},"account":{"id":%q}}`, svcZone, svcAcct)
	switch {
	case w == "sql query":
		if dry {
			fmt.Print(`{"method":"POST","url":"https://api.cloudflare.com/client/v4/analytics/sql"}`)
			return 0
		}
		sql := ""
		for _, a := range args {
			if strings.HasPrefix(a, "SELECT ") {
				sql = a
			}
		}
		_, rest, _ := strings.Cut(sql, "rayId = '")
		ray, _, _ := strings.Cut(rest, "'")
		if strings.HasPrefix(ray, "0000") {
			fmt.Print(`{"data":[]}`)
			return 0
		}
		fmt.Printf(`{"data":[{"rayId":%q,"timestamp":"2026-11-04 11:17:20","clientRequestHTTPHost":"www.example.com","clientRequestPath":"/wp-login.php","clientRequestScheme":"https","edgeResponseStatus":"403","originResponseStatus":"0","securityAction":"block","userAgent":"curl/8.0","clientCountryName":"GB","zoneTag":%q}]}`, ray, svcZone)
	case strings.HasPrefix(w, "logs rayid get"), w == "logs datasets list":
		return denied()
	case w == "rulesets list":
		fmt.Printf(`[{"id":%q,"kind":"zone","phase":"http_request_firewall_custom","name":"default"}]`, svcRS)
	case w == "rulesets get "+svcRS:
		fmt.Printf(`{"id":%q,"kind":"zone","phase":"http_request_firewall_custom","name":"default","rules":[{"id":%q,"action":"block","description":"Block WordPress login","expression":"(http.request.uri.path contains \"/wp-login.php\")","enabled":true}]}`, svcRS, svcRule)
	case strings.HasPrefix(w, "zones settings get"):
		fmt.Print(`{"value":"medium"}`)
	case w == "bot-management get":
		fmt.Print(`{}`)
	case w == "zones get":
		fmt.Print(zone)
	case w == "zones list":
		if flag("--name") == "example.com" {
			fmt.Print("[" + zone + "]")
		} else {
			fmt.Print("[]")
		}
	case w == "accounts list":
		fmt.Printf(`[{"id":%q,"name":"Acme"}]`, svcAcct)
	case w == "accounts logs audit list":
		if os.Getenv("CLOUDFLARE_ACCOUNT_ID") != svcAcct {
			return denied()
		}
		fmt.Printf(`[{"id":"a1","action":{"time":"2026-11-04T10:02:00Z","type":"update","result":"success"},"actor":{"email":"dev@example.com","type":"user","context":"dash"},"resource":{"product":"rulesets","type":"ruleset.rule","request":{"enabled":true}},"zone":{"id":%q,"name":"example.com"}}]`, svcZone)
	case w == "request-tracers traces create":
		var file string
		for _, a := range args {
			if f, ok := strings.CutPrefix(a, "--body=@"); ok {
				file = f
			}
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return denied()
		}
		if dry {
			var body any
			_ = json.Unmarshal(raw, &body)
			out, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://api.cloudflare.com/client/v4/accounts/" + os.Getenv("CLOUDFLARE_ACCOUNT_ID") + "/request-tracer/trace", "body": body})
			fmt.Print(string(out))
			return 0
		}
		fmt.Printf(`{"status_code":0,"trace":[{"step_name":"http_request_firewall_custom","type":"phase","matched":true,"trace":[{"step_name":%q,"type":"ruleset","matched":true,"trace":[{"step_name":%q,"type":"rule","action":"block","description":"Block WordPress login","matched":%t}]}]}]}`,
			svcRS, svcRule, strings.Contains(string(raw), "wp-login"))
	default:
		fmt.Fprintln(os.Stderr, "┌ Error\n│ Unknown command: "+w+"\n└")
		return 1
	}
	return 0
}

func fakeService(t *testing.T, c store.Customer) (*Service, *store.Customer, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("no test executable: %v", err)
	}
	t.Setenv("RAYSCOPE_CF", exe)
	t.Setenv("RAYSCOPE_FAKE_SVC_CF", "1")
	log := filepath.Join(t.TempDir(), "calls.log")
	t.Setenv("RAYSCOPE_FAKE_LOG", log)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.Name == "" {
		c.Name = "Acme"
	}
	saved, err := st.SaveCustomer(c)
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Source: "cli"}, saved, log
}

func countCalls(t *testing.T, log, prefix string) int {
	t.Helper()
	b, _ := os.ReadFile(log)
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func TestCFRayBatchEndToEnd(t *testing.T) {
	svc, c, log := fakeService(t, store.Customer{CFProfile: "acme", AccountID: svcAcct})
	run, err := svc.CFRayBatch(context.Background(), c.ID, RayOptions{Zone: "www.example.com"},
		[]string{"1111222233334444-LHR, 5555666677778888\nnot-a-ray", "0000aaaabbbbcccc", "1111222233334444"})
	if err != nil {
		t.Fatal(err)
	}
	b := run.Result
	if len(b.Rows) != 3 || len(b.Invalid) != 1 || b.Zone != "example.com" {
		t.Fatalf("rows=%d invalid=%v zone=%q", len(b.Rows), b.Invalid, b.Zone)
	}
	if b.Rows[0].RayID != "1111222233334444" || b.Rows[0].Outcome != "blocked" || b.Rows[0].Rule != "Block WordPress login" || b.Rows[0].RuleSource != "likely" {
		t.Errorf("row 0 = %+v", b.Rows[0])
	}
	if b.Rows[2].Outcome != "not_found" {
		t.Errorf("row 2 = %+v", b.Rows[2])
	}
	if b.Counts["blocked"] != 2 || b.Counts["not_found"] != 1 {
		t.Errorf("counts = %v", b.Counts)
	}
	// The zone is resolved once for the whole batch (www.example.com, then example.com).
	if n := countCalls(t, log, "zones list"); n != 2 {
		t.Errorf("zones list called %d times, want 2 (shared resolution)", n)
	}
	if n := countCalls(t, log, "accounts logs audit list"); n != 0 {
		t.Errorf("a batch must skip the audit log, got %d calls", n)
	}
	es, _ := svc.Store.List(store.ListOptions{})
	kinds := map[string]int{}
	for _, e := range es {
		kinds[e.Kind]++
	}
	if kinds["ray"] != 3 || kinds["raybatch"] != 1 {
		t.Errorf("history kinds = %v, want 3 ray + 1 raybatch", kinds)
	}
	for _, r := range b.Rows {
		if r.HistoryID == "" {
			t.Errorf("row %s has no history id", r.RayID)
		}
	}
}

func TestCFRayBatchRejects(t *testing.T) {
	svc := &Service{NoSave: true}
	many := make([]string, cfcli.MaxRayBatch+1)
	for i := range many {
		many[i] = fmt.Sprintf("%016x", i+1)
	}
	for name, ids := range map[string][]string{"empty": nil, "only invalid": {"nope", "x"}, "too many": many} {
		if _, err := svc.CFRayBatch(context.Background(), "acme", RayOptions{}, ids); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCFRayWithSimulationAndChanges(t *testing.T) {
	svc, c, log := fakeService(t, store.Customer{CFProfile: "acme", AccountID: svcAcct})
	run, err := svc.CFRayWith(context.Background(), c.ID, RayOptions{RayID: "1111222233334444", Zone: "example.com", Simulate: true})
	if err != nil {
		t.Fatal(err)
	}
	r := run.Result
	if r.Simulation == nil || r.Simulation.Outcome != "blocked" || len(r.Simulation.Confirms) != 1 || r.Simulation.Confirms[0] != svcRule {
		t.Fatalf("simulation = %+v", r.Simulation)
	}
	if !strings.Contains(r.Simulation.Request.URL, "https://www.example.com/wp-login.php") || r.Simulation.Request.Country != "GB" {
		t.Errorf("simulated request = %+v", r.Simulation.Request)
	}
	if r.Changes == nil || len(r.Changes.Entries) != 1 || !r.Changes.Entries[0].Security {
		t.Errorf("changes = %+v", r.Changes)
	}
	e, err := svc.Store.Get(run.HistoryID)
	if err != nil || !strings.Contains(e.Summary, "simulation: blocked") || !strings.Contains(e.Summary, "1 change(s)") || strings.Contains(e.Summary, "auditLogs") {
		t.Errorf("history summary = %q (%v)", e.Summary, err)
	}
	if left, _ := filepath.Glob(filepath.Join(svc.cfDir(c.ID), "trace-*.json")); len(left) != 0 {
		t.Errorf("trace body files left: %v", left)
	}
	if countCalls(t, log, "request-tracers traces create") != 2 {
		t.Error("want one dry-run and one real trace")
	}

	// Without simulate, no tracer call; changes can be switched off.
	before := countCalls(t, log, "request-tracers")
	run, err = svc.CFRayWith(context.Background(), c.ID, RayOptions{RayID: "1111222233334444", Zone: "example.com", ChangesBeforeHours: -1})
	if err != nil || run.Result.Simulation != nil || run.Result.Changes != nil || countCalls(t, log, "request-tracers") != before {
		t.Errorf("plain lookup: err=%v sim=%v changes=%v", err, run.Result.Simulation, run.Result.Changes)
	}
}

func TestCFChangesAndTrace(t *testing.T) {
	svc, c, log := fakeService(t, store.Customer{CFProfile: "acme", Zones: []string{"example.com"}})
	// No account id on the customer: the profile's only account is used.
	ch, err := svc.CFChanges(context.Background(), c.ID, "", 6*time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Result.AccountID != svcAcct || len(ch.Result.Entries) != 1 || ch.Result.API != "v2" {
		t.Errorf("changes = %+v", ch.Result)
	}
	e, _ := svc.Store.Get(ch.HistoryID)
	if e == nil || e.Kind != "cfchanges" || e.Status != "warn" || !strings.Contains(e.Summary, "1 change(s) · last 6h · 1 security · by dev@example.com") {
		t.Errorf("history = %+v", e)
	}
	if _, err := svc.CFChanges(context.Background(), c.ID, "", 100*24*time.Hour, 0); err == nil {
		t.Error("a window over 90 days must be refused")
	}

	tr, err := svc.CFRequestTrace(context.Background(), c.ID, cfcli.TraceRequest{URL: "https://www.example.com/wp-login.php", Country: "gb"})
	if err != nil {
		t.Fatal(err)
	}
	if tr.Result.Outcome != "blocked" || tr.Result.AccountID != svcAcct || tr.Result.Zone != "example.com" {
		t.Errorf("trace = %+v", tr.Result)
	}
	if e, _ := svc.Store.Get(tr.HistoryID); e == nil || e.Kind != "cftrace" || e.Status != "bad" {
		t.Errorf("trace history = %+v", e)
	}
	before := countCalls(t, log, "request-tracers")
	if _, err := svc.CFRequestTrace(context.Background(), c.ID, cfcli.TraceRequest{URL: "https://example.org/"}); err == nil {
		t.Error("a host outside the customer's zones must be refused")
	}
	if _, err := svc.CFRequestTrace(context.Background(), c.ID, cfcli.TraceRequest{URL: "https://www.example.com/", Headers: []cfcli.TraceHeader{{Name: "Cookie", Value: "s=1"}}}); err == nil {
		t.Error("a disallowed header must be refused")
	}
	if countCalls(t, log, "request-tracers") != before {
		t.Error("refused simulations must not reach cf")
	}
}

func TestRaySpecOptions(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Store: st}
	one := &store.Customer{ID: "one", Zones: []string{"example.com"}}
	spec, err := svc.raySpec(one, RayOptions{RayID: "x", ChangesBeforeHours: 6, ChangesAfterHours: 2})
	if err != nil || spec.Zone != "example.com" || spec.ChangesBefore != 6*time.Hour || spec.ChangesAfter != 2*time.Hour || spec.NoChanges {
		t.Errorf("spec = %+v, %v", spec, err)
	}
	if spec, _ := svc.raySpec(one, RayOptions{ChangesBeforeHours: -1}); !spec.NoChanges {
		t.Error("negative changes window must skip the audit log")
	}
	if _, err := svc.raySpec(&store.Customer{ID: "none"}, RayOptions{}); err == nil {
		t.Error("no zone and no account must be an error")
	}
	if spec, err := svc.raySpec(&store.Customer{ID: "acct", AccountID: svcAcct}, RayOptions{}); err != nil || spec.Zone != "" {
		t.Errorf("with an account the whole account is searched: %+v %v", spec.Zone, err)
	}
}

func TestZoneScopeHelpers(t *testing.T) {
	snap := &cfcli.Snapshot{Zones: []cfcli.Zone{{Name: "Example.com."}, {Name: "shop.example.net"}}}
	got := zoneNames(&store.Customer{Zones: []string{"example.com", svcZone, "other.org"}}, snap)
	if strings.Join(got, ",") != "example.com,shop.example.net,other.org" {
		t.Errorf("zoneNames = %v", got)
	}
	for host, want := range map[string]bool{"www.example.com": true, "example.com": true, "badexample.com": false, "": false, "a.shop.example.net": true} {
		if hostInZones(host, got) != want {
			t.Errorf("hostInZones(%q) != %v", host, want)
		}
	}
	for d, want := range map[time.Duration]string{24 * time.Hour: "24h", 72 * time.Hour: "3d", 90 * time.Minute: "1h30m0s", 6 * time.Hour: "6h"} {
		if got := humanSpan(d); got != want {
			t.Errorf("humanSpan(%s) = %q, want %q", d, got, want)
		}
	}
}
