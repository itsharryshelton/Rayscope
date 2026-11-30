package app

import (
	"github.com/itsharryshelton/rayscope/internal/service"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// CFPullWith refreshes a customer's Cloudflare snapshot with options (settings,
// full config). Every cf call is a read. The result includes the changes
// since the previous pull.
func (a *App) CFPullWith(customerID string, opt service.PullOptions) (*service.PullResult, error) {
	return a.svc.CFPullWith(a.ctx, customerID, opt)
}

// CFAudit audits the customer's stored snapshot (no network) and records it.
func (a *App) CFAudit(customerID string) (*service.AuditRun, error) {
	return a.svc.CFAudit(customerID)
}

// CFDiff compares the customer's current snapshot with an archived one ("" =
// the previous pull). Stored data only; not recorded in history.
func (a *App) CFDiff(customerID, against string) (*service.DiffRun, error) {
	return a.svc.CFDiff(customerID, against, false)
}

// CFSnapshotVersions lists the customer's archived snapshots, newest first.
func (a *App) CFSnapshotVersions(customerID string) ([]store.DataVersion, error) {
	return a.svc.CFSnapshotVersions(customerID)
}
