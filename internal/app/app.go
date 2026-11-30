// Package app holds the methods exposed to the UI. The same App is bound to
// the Wails desktop window and served over the optional local HTTP bridge.
package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/curlcmd"
	"github.com/itsharryshelton/rayscope/internal/exposure"
	"github.com/itsharryshelton/rayscope/internal/nmap"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
	"github.com/itsharryshelton/rayscope/internal/suite"
)

// App is the UI-facing API. Exported methods become JS functions.
type App struct {
	ctx context.Context
	svc *service.Service
}

// New creates an App backed by the shared store.
func New(source string) (*App, error) {
	svc, err := service.New(source)
	if err != nil {
		return nil, err
	}
	return &App{ctx: context.Background(), svc: svc}, nil
}

// StartupHook returns the Wails OnStartup callback. It is a function rather
// than a method so it is not exposed to JavaScript as a bound method.
func StartupHook(a *App) func(ctx context.Context) {
	return func(ctx context.Context) { a.ctx = ctx }
}

// Info describes the installation, used by the Settings/Claude panel.
type Info struct {
	Version    string `json:"version"`
	DataDir    string `json:"dataDir"`
	CLIPath    string `json:"cliPath"`
	CLIFound   bool   `json:"cliFound"`
	MCPCommand string `json:"mcpCommand"`
	OS         string `json:"os"`
}

// Info returns version, data dir and the Claude Code MCP registration command.
func (a *App) Info() Info {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	name := "rayscope-cli"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	cli := filepath.Join(dir, name)
	_, err := os.Stat(cli)
	if err != nil && strings.Contains(strings.ToLower(filepath.Base(exe)), "rayscope-cli") {
		cli, err = exe, nil
	}
	return Info{
		Version:    service.Version,
		DataDir:    a.svc.Store.Dir,
		CLIPath:    cli,
		CLIFound:   err == nil,
		MCPCommand: `claude mcp add --scope user rayscope -- "` + cli + `" mcp`,
		OS:         runtime.GOOS,
	}
}

// UAPresets lists client profiles for the matrix and header presets.
func (a *App) UAPresets() []probe.UAPreset { return probe.UAPresets }

// Request performs an HTTP request.
func (a *App) Request(spec probe.RequestSpec) *service.RequestRun {
	return a.svc.Request(a.ctx, spec)
}

// CurlRun is the result of running a pasted curl command.
type CurlRun struct {
	Run      *service.RequestRun `json:"run"`
	Warnings []string            `json:"warnings,omitempty"`
}

// RunCurl parses and runs a curl command.
func (a *App) RunCurl(cmd string) (*CurlRun, error) {
	run, warns, err := a.svc.RunCurl(a.ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &CurlRun{Run: run, Warnings: warns}, nil
}

// ParseCurl converts a curl command to a spec without running it.
func (a *App) ParseCurl(cmd string) (*curlcmd.ParseResult, error) { return curlcmd.Parse(cmd) }

// ToCurl renders a spec as a curl command.
func (a *App) ToCurl(spec probe.RequestSpec, opt curlcmd.ExportOptions) string {
	return curlcmd.Export(probe.Normalize(spec), opt)
}

// TLS inspects a TLS endpoint.
func (a *App) TLS(spec probe.TLSSpec) *service.TLSRun { return a.svc.TLS(a.ctx, spec) }

// DNS resolves a name.
func (a *App) DNS(spec probe.DNSSpec) *service.DNSRun { return a.svc.DNS(a.ctx, spec) }

// Matrix runs the WAF/403 client matrix.
func (a *App) Matrix(spec probe.MatrixSpec) *service.MatrixRun { return a.svc.Matrix(a.ctx, spec) }

// Compare runs two arbitrary requests side by side.
func (a *App) Compare(spec probe.CompareSpec) *service.CompareRun { return a.svc.Compare(a.ctx, spec) }

// EdgeVsOrigin compares the normal (edge) path with a direct-to-origin request.
func (a *App) EdgeVsOrigin(base probe.RequestSpec, originIP string, originInsecure bool) (*service.CompareRun, error) {
	if strings.TrimSpace(originIP) == "" {
		return nil, errors.New("origin IP is required")
	}
	return a.svc.Compare(a.ctx, probe.EdgeVsOrigin(base, strings.TrimSpace(originIP), originInsecure)), nil
}

// Trace fetches /cdn-cgi/trace.
func (a *App) Trace(spec probe.TraceSpec) *service.TraceRun { return a.svc.Trace(a.ctx, spec) }

// HistoryList lists history metadata, newest first.
func (a *App) HistoryList(opt store.ListOptions) ([]store.Entry, error) { return a.svc.Store.List(opt) }

// HistoryGet loads one entry including its data.
func (a *App) HistoryGet(id string) (*store.Entry, error) { return a.svc.Store.Get(id) }

// HistoryAnnotate adds a note to an entry.
func (a *App) HistoryAnnotate(id, text string) (*store.Entry, error) {
	return a.svc.Store.Annotate(id, "you", text)
}

// HistoryDelete deletes an entry.
func (a *App) HistoryDelete(id string) error { return a.svc.Store.Delete(id) }

// HistoryClear deletes all entries.
func (a *App) HistoryClear() error { return a.svc.Store.Clear() }

// SuiteList lists saved suites.
func (a *App) SuiteList() ([]store.SuiteMeta, error) { return a.svc.Store.ListSuites() }

// SuiteGet loads a suite.
func (a *App) SuiteGet(id string) (*suite.Suite, error) { return a.svc.Store.GetSuite(id) }

// SuiteSave creates or replaces a suite.
func (a *App) SuiteSave(su suite.Suite) (*suite.Suite, error) {
	return a.svc.Store.SaveSuite(su, "you")
}

// SuiteDelete deletes a suite.
func (a *App) SuiteDelete(id string) error { return a.svc.Store.DeleteSuite(id) }

// SuiteRun runs a saved suite.
func (a *App) SuiteRun(id string) (*service.SuiteRun, error) { return a.svc.RunSuite(a.ctx, id) }

// SuiteAddTest appends a test to a suite, creating the suite (by name) if id is empty or missing.
func (a *App) SuiteAddTest(id, name string, t suite.Test) (*suite.Suite, error) {
	var su *suite.Suite
	if id != "" {
		su, _ = a.svc.Store.GetSuite(id)
	}
	if su == nil {
		if strings.TrimSpace(name) == "" {
			return nil, errors.New("suite name is required")
		}
		su = &suite.Suite{Name: name}
		if id != "" {
			su.ID = id
		}
	}
	su.Tests = append(su.Tests, t)
	return a.svc.Store.SaveSuite(*su, "you")
}

// RunTest runs one test without saving it.
func (a *App) RunTest(d suite.Defaults, t suite.Test) suite.TestResult {
	return a.svc.RunTest(a.ctx, d, t)
}

// ---- Customers ----

// CustomerList lists all customers.
func (a *App) CustomerList() ([]store.Customer, error) { return a.svc.Store.ListCustomers() }

// CustomerGet loads one customer.
func (a *App) CustomerGet(id string) (*store.Customer, error) { return a.svc.Store.GetCustomer(id) }

// CustomerSave creates or replaces a customer.
func (a *App) CustomerSave(c store.Customer) (*store.Customer, error) {
	return a.svc.Store.SaveCustomer(c)
}

// CustomerDelete removes a customer.
func (a *App) CustomerDelete(id string) error { return a.svc.Store.DeleteCustomer(id) }

// ActiveCustomer returns the active customer id ("" if none).
func (a *App) ActiveCustomer() string { return a.svc.Store.ActiveCustomer() }

// SetActiveCustomer sets or clears the active customer.
func (a *App) SetActiveCustomer(id string) error { return a.svc.Store.SetActiveCustomer(id) }

// ---- Cloudflare (cf CLI) ----

// CFStatus reports whether the cf CLI is available.
func (a *App) CFStatus() service.CFStatus { return a.svc.CFStatus(a.ctx) }

// CFProfiles lists cf auth profiles.
func (a *App) CFProfiles() ([]cfcli.Profile, error) { return a.svc.CFProfiles(a.ctx) }

// CFAccounts lists accounts visible to a profile.
func (a *App) CFAccounts(profile string) ([]cfcli.Account, error) {
	return a.svc.CFAccounts(a.ctx, profile)
}

// CFPull refreshes a customer's Cloudflare snapshot.
func (a *App) CFPull(customerID string, settings bool) (*service.PullResult, error) {
	return a.svc.CFPull(a.ctx, customerID, settings)
}

// CFData returns the stored snapshot for a customer (nil if none pulled yet).
func (a *App) CFData(customerID string) (*cfcli.Snapshot, error) { return a.svc.CFData(customerID) }

// CFRay looks up a Ray ID in a customer's Cloudflare account: analytics,
// logs, security events, the rules involved and a verdict. zone may be blank
// when the customer has one zone or an account id; hours <= 0 means 7 days.
func (a *App) CFRay(customerID, zone, rayID string, hours int) (*service.RayRunResult, error) {
	return a.svc.CFRay(a.ctx, customerID, zone, rayID, hours)
}

// ---- nmap ----

// NmapStatus reports whether nmap is installed.
func (a *App) NmapStatus() nmap.Status { return nmap.GetStatus(a.ctx) }

// NmapProfiles lists the built-in scan profiles.
func (a *App) NmapProfiles() any {
	return map[string]any{"profiles": nmap.Profiles, "scripts": nmap.AllowedScripts}
}

// NmapRun runs a port scan.
func (a *App) NmapRun(spec nmap.Spec) *service.NmapRunResult { return a.svc.NmapRun(a.ctx, spec) }

// ---- Exposure ----

// Exposure checks whether a Cloudflare-fronted host is reachable directly.
func (a *App) Exposure(spec exposure.Spec) *service.ExposureRunResult {
	return a.svc.ExposureRun(a.ctx, spec)
}
