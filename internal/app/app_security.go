package app

import (
	"github.com/itsharryshelton/rayscope/internal/cfcli"
	"github.com/itsharryshelton/rayscope/internal/cfips"
)

// ---- Privacy / platform settings ----

// KeepSecrets reports whether history keeps credentials verbatim (default
// false: redacted before saving).
func (a *App) KeepSecrets() bool { return a.svc.KeepSecrets() }

// SetKeepSecrets turns keeping credentials in history on or off.
func (a *App) SetKeepSecrets(on bool) error { return a.svc.SetKeepSecrets(on) }

// RedactHistory redacts credentials in runs already in history and returns
// how many entries changed.
func (a *App) RedactHistory() (int, error) { return a.svc.RedactHistory() }

// CFIPs reports the Cloudflare IP ranges in use (live, cached or embedded);
// refresh fetches Cloudflare's public list first. A failed refresh keeps the
// current list and reports the error in the status.
func (a *App) CFIPs(refresh bool) cfips.Status {
	st, _ := a.svc.CFIPs(a.ctx, refresh)
	return st
}

// CFOriginCandidates lists the customer's pulled DNS hostnames whose A/AAAA
// content is neither Cloudflare's nor the customer's own edge prefixes.
func (a *App) CFOriginCandidates(customerID string) ([]cfcli.OriginCandidate, error) {
	return a.svc.OriginCandidates(customerID)
}
