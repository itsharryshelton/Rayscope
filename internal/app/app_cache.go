package app

import (
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// CacheCheck sends a URL several times and explains its cache behaviour
// (progression, bypass causes, edge TTL, Vary, cache key, Accept-Encoding).
func (a *App) CacheCheck(spec probe.CacheSpec) *service.CacheRun { return a.svc.Cache(a.ctx, spec) }
