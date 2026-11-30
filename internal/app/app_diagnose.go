package app

import (
	"github.com/itsharryshelton/rayscope/internal/diagnose"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// Diagnose explains Cloudflare 52x errors for a host: edge check, direct
// probes of each origin IP (TCP, TLS + certificate, HTTP, timed HTTPS) and a
// prediction for every SSL/TLS mode. Origin IPs and the zone's SSL/TLS mode
// default to the active customer's pulled data.
func (a *App) Diagnose(spec diagnose.Spec) *service.DiagnoseRun {
	return a.svc.Diagnose(a.ctx, spec)
}
