package app

import (
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// DNSTakeover checks CNAME records — the active (or given) customer's pulled
// Cloudflare DNS, and/or the given hostnames — for dangling targets on
// takeover-prone platforms. DNS lookups plus at most one GET per live host.
func (a *App) DNSTakeover(req service.TakeoverRequest) (*service.TakeoverRun, error) {
	return a.svc.DNSTakeover(a.ctx, req)
}

// TakeoverServices lists the takeover-prone platforms the check knows about.
func (a *App) TakeoverServices() []probe.TakeoverService { return probe.TakeoverServices }
