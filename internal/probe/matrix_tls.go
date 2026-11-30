package probe

import (
	"fmt"
	"strings"
)

// rowOutcome is a short description of a matrix row's result.
func rowOutcome(r MatrixRow) string {
	if r.Status == 0 {
		return "error"
	}
	out := fmt.Sprint(r.Status)
	if r.Block != nil && r.Block.Blocked {
		out += " " + r.Block.Kind
	}
	return out
}

// tlsProfileFlags compares rows that differ only by TLS profile: the key Bot
// Management question is whether the User-Agent or the TLS/HTTP2
// fingerprint decides the outcome.
func tlsProfileFlags(rows []MatrixRow) []Flag {
	type key struct{ ua, method, version string }
	groups := map[key][]MatrixRow{}
	var order []key
	profiles := map[string]bool{}
	var out []Flag
	refused := 0
	for _, r := range rows {
		if strings.HasPrefix(r.Error, "browser TLS profiles are limited") { // ErrBrowserTLSScope and the service's detailed variant
			refused++
		}
	}
	if refused > 0 {
		out = append(out, Flag{Level: "warn", Text: fmt.Sprintf("%d browser-TLS-profile variant(s) refused: browser profiles only run against the active customer's zones", refused)})
	}
	for _, r := range rows {
		if r.Status == 0 {
			continue // errors say nothing about how the fingerprint was treated
		}
		profiles[r.TLSProfile] = true
		k := key{r.UAKey + "\x00" + r.UserAgent, r.Method, r.HTTPVersion}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	if len(profiles) < 2 {
		return out
	}
	var differ []string
	compared := 0
	for _, k := range order {
		g := groups[k]
		if len(g) < 2 {
			continue
		}
		compared++
		same := true
		for _, r := range g[1:] {
			if rowOutcome(r) != rowOutcome(g[0]) {
				same = false
			}
		}
		if same {
			continue
		}
		var parts []string
		for _, r := range g {
			parts = append(parts, "TLS "+r.TLSProfile+" → "+rowOutcome(r))
		}
		name := strings.TrimSuffix(g[0].Label, " · TLS "+g[0].TLSProfile)
		differ = append(differ, name+": "+strings.Join(parts, ", "))
	}
	if compared == 0 {
		return out
	}
	if len(differ) == 0 {
		return append(out, Flag{Level: "info", Text: "TLS fingerprint made no difference: each client got the same result with every TLS profile"})
	}
	out = append(out, Flag{Level: "warn", Text: "The TLS fingerprint changes the outcome for the same User-Agent — Bot Management (or a JA3/JA4 rule) is keying on the TLS/HTTP2 fingerprint, not just the UA"})
	for _, d := range differ {
		out = append(out, Flag{Level: "info", Text: d})
	}
	return out
}
