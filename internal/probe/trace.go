package probe

import (
	"context"
	"strings"
	"time"
)

// TraceSpec requests /cdn-cgi/trace from a Cloudflare-proxied host.
type TraceSpec struct {
	Host        string `json:"host" jsonschema:"hostname or URL of a Cloudflare-proxied site"`
	ResolveIP   string `json:"resolveIp,omitempty" jsonschema:"pin to a specific edge IP"`
	HTTPVersion string `json:"httpVersion,omitempty"`
}

// TraceResult holds the parsed key=value pairs.
type TraceResult struct {
	Spec      TraceSpec `json:"spec"`
	StartedAt time.Time `json:"startedAt"`
	URL       string    `json:"url"`
	Status    int       `json:"status"`
	Fields    []Header  `json:"fields"`
	ColoName  string    `json:"coloName,omitempty"`
	RayID     string    `json:"rayId,omitempty"`
	Error     string    `json:"error,omitempty"`
	TotalMs   float64   `json:"totalMs"`
}

// CFTrace fetches https://<host>/cdn-cgi/trace and parses it.
func CFTrace(ctx context.Context, spec TraceSpec) *TraceResult {
	host := normaliseName(spec.Host)
	out := &TraceResult{Spec: spec, StartedAt: time.Now(), URL: "https://" + host + "/cdn-cgi/trace"}
	if host == "" {
		out.Error = "host is required"
		return out
	}
	r := Do(ctx, RequestSpec{URL: out.URL, ResolveIP: spec.ResolveIP, HTTPVersion: spec.HTTPVersion, TimeoutMs: 10000})
	hop := r.Final()
	if hop == nil {
		out.Error = r.Error
		return out
	}
	out.Status = hop.Status
	out.TotalMs = hop.Timing.TotalMs
	out.RayID = hop.Detect.RayID
	if r.Error != "" {
		out.Error = r.Error
		return out
	}
	if hop.Status != 200 || !strings.Contains(hop.Body, "colo=") {
		out.Error = "no trace output — host may not be proxied by Cloudflare (status " + hop.StatusText + ")"
		return out
	}
	for _, line := range strings.Split(hop.Body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		out.Fields = append(out.Fields, Header{Name: k, Value: v})
		if k == "colo" {
			out.ColoName = ColoName(v)
		}
	}
	return out
}
