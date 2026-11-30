package app

import (
	"time"

	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// ---- Cloudflare incident tools (audit log, request tracer, batch Ray) ----
// All read-only: GETs through the cf CLI, plus the request tracer's
// simulation (validated, dry-run verified; see cfcli/tracer.go).

// CFRayLookup looks up a Ray ID with options: the audit-log window around
// the request and, when no log names the rule, a request-tracer simulation.
func (a *App) CFRayLookup(customerID string, opts service.RayOptions) (*service.RayRunResult, error) {
	return a.svc.CFRayWith(a.ctx, customerID, opts)
}

// CFRayBatch looks up several Ray IDs (at most 25) and returns a summary
// table; each ray is also recorded in history on its own.
func (a *App) CFRayBatch(customerID string, opts service.RayOptions, ids []string) (*service.RayBatchRun, error) {
	return a.svc.CFRayBatch(a.ctx, customerID, opts, ids)
}

// CFChanges reads the account audit log for the last `hours` hours (default
// 24), optionally for one zone.
func (a *App) CFChanges(customerID, zone string, hours int) (*service.ChangesRunResult, error) {
	return a.svc.CFChanges(a.ctx, customerID, zone, time.Duration(hours)*time.Hour, 0)
}

// CFRequestTrace simulates a request through one of the customer's zones
// with Cloudflare's request tracer (current configuration; nothing reaches
// the origin).
func (a *App) CFRequestTrace(customerID string, req cfcli.TraceRequest) (*service.TraceRunResult, error) {
	return a.svc.CFRequestTrace(a.ctx, customerID, req)
}

// CFTraceOptions lists what a simulation accepts, for the UI's form.
func (a *App) CFTraceOptions() map[string]any {
	return map[string]any{"methods": cfcli.TraceMethods, "headers": cfcli.TraceHeaderAllow, "maxBatch": cfcli.MaxRayBatch}
}
