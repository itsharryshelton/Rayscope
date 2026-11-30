package suite

import (
	"fmt"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// evaluateEdge checks the Cloudflare edge assertions: cf-mitigated, colo and
// Ray ID presence.
func evaluateEdge(e Expect, hop *probe.Hop) []Check {
	var cs []Check
	if m := strings.TrimSpace(e.Mitigated); m != "" {
		var vals []string
		for _, h := range hop.Headers {
			if strings.EqualFold(h.Name, "cf-mitigated") {
				vals = append(vals, h.Value)
			}
		}
		v := strings.Join(vals, ", ")
		cs = append(cs, Check{Desc: fmt.Sprintf("cf-mitigated contains %q", m), Actual: v,
			Pass: strings.Contains(strings.ToLower(v), strings.ToLower(m))})
	}
	if len(e.Colo) > 0 {
		ok := false
		for _, c := range e.Colo {
			ok = ok || (hop.Detect.Colo != "" && strings.EqualFold(strings.TrimSpace(c), hop.Detect.Colo))
		}
		cs = append(cs, Check{Desc: "colo in " + strings.ToUpper(strings.Join(e.Colo, "|")), Actual: hop.Detect.Colo, Pass: ok})
	}
	if e.RayPresent != nil {
		cs = append(cs, Check{Desc: fmt.Sprintf("cf-ray present = %v", *e.RayPresent), Actual: hop.Detect.RayID,
			Pass: (hop.Detect.RayID != "") == *e.RayPresent})
	}
	return cs
}
