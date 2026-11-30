package view

import "github.com/itsharryshelton/rayscope/internal/probe"

// Cache is a compact cache-check result: conclusions first, then the
// per-try headers that back them.
type Cache struct {
	HistoryID   string               `json:"historyId,omitempty"`
	URL         string               `json:"url"`
	CDN         string               `json:"cdn,omitempty"`
	Progression string               `json:"progression"`
	Pattern     string               `json:"pattern"`
	Colos       []string             `json:"colos,omitempty"`
	TTL         *probe.EdgeTTL       `json:"edgeTtl,omitempty"`
	Findings    []probe.CacheFinding `json:"findings"`
	Flags       []string             `json:"flags,omitempty"`
	Tries       []probe.CacheTry     `json:"tries"`
	Bust        []probe.CacheTry     `json:"bust,omitempty"`
	Encodings   []probe.CacheTry     `json:"encodings,omitempty"`
	Error       string               `json:"error,omitempty"`
}

// CacheOf trims a cache result for agents.
func CacheOf(id string, r *probe.CacheResult) Cache {
	return Cache{HistoryID: id, URL: r.URL, CDN: r.CDN, Progression: r.Progression, Pattern: r.Pattern, Colos: r.Colos,
		TTL: r.TTL, Findings: r.Findings, Flags: FlagTexts(r.Flags), Tries: r.Tries, Bust: r.Bust, Encodings: r.Encodings, Error: r.Error}
}
