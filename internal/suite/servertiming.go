package suite

import (
	"fmt"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// cfDur picks a Cloudflare Server-Timing duration from a hop, or nil.
func cfDur(hop *probe.Hop, pick func(*probe.CFTiming) *float64) *float64 {
	if hop.Detect.CFTiming == nil {
		return nil
	}
	return pick(hop.Detect.CFTiming)
}

// durActual is the "actual" shown for a Server-Timing assertion.
func durActual(v *float64, metric string) string {
	if v == nil {
		return "no " + metric + " in Server-Timing"
	}
	return fmt.Sprintf("%.0fms", *v)
}
