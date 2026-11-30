package service

import (
	"context"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// CacheRun is a cache check plus its history id.
type CacheRun struct {
	HistoryID string             `json:"historyId,omitempty"`
	Result    *probe.CacheResult `json:"result"`
}

// Cache sends a URL several times and explains the cache behaviour. The
// whole check is one history entry (kind "cache") with every try in it.
func (s *Service) Cache(ctx context.Context, spec probe.CacheSpec) *CacheRun {
	res := probe.CacheCheck(s.tlsGate(ctx), spec)
	return &CacheRun{HistoryID: s.save(cacheEntry(res), res), Result: res}
}

func cacheEntry(res *probe.CacheResult) store.Entry {
	e := store.Entry{Kind: "cache", Title: "Cache " + res.URL, Target: res.URL, CreatedAt: res.StartedAt, Status: flagStatus(res.Flags)}
	var parts []string
	if res.Progression != "" {
		parts = append(parts, res.Progression)
	}
	if res.CDN != "" {
		p := res.CDN
		if len(res.Colos) > 0 {
			p += " " + strings.Join(res.Colos, "/")
		}
		parts = append(parts, p)
	}
	if res.TTL != nil && res.TTL.Seconds != nil {
		parts = append(parts, "edge TTL "+probe.HumanSeconds(*res.TTL.Seconds))
	}
	for _, f := range res.Findings {
		if f.Level == "bad" {
			parts = append(parts, f.Title)
			break
		}
	}
	if res.Error != "" {
		parts = append(parts, res.Error)
		e.Status = "bad"
	}
	if res.Spec.ResolveIP != "" {
		e.Tags = append(e.Tags, "resolve:"+res.Spec.ResolveIP)
	}
	e.Summary = strings.Join(parts, " · ")
	return e
}
