package app

import (
	"errors"

	"github.com/itsharryshelton/rayscope/internal/har"
	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/service"
)

// ImportHAR imports a HAR export the page read from a local file. Secrets
// are stripped before anything is stored or returned. name is the file name.
func (a *App) ImportHAR(text, name string) (*service.HARRun, error) {
	if text == "" {
		return nil, errors.New("the file is empty")
	}
	return a.svc.ImportHAR([]byte(text), name)
}

// HARReplaySpec turns an imported HAR entry into a request for the Request
// view, leaving out redacted headers and query parameters.
func (a *App) HARReplaySpec(e har.Entry) probe.RequestSpec { return har.ReplaySpec(e) }

// BuildReport renders a customer-facing report from history. With Save it is
// written to the data directory's reports folder (never an arbitrary path).
func (a *App) BuildReport(spec service.ReportSpec) (*service.ReportRun, error) {
	return a.svc.BuildReport(spec)
}
