package diagnose

import (
	"fmt"
	"strings"
)

// Compact is an agent-friendly digest of a Result: verdicts and mode
// predictions in full, one line per origin check.
type Compact struct {
	HistoryID string           `json:"historyId,omitempty"`
	Host      string           `json:"host"`
	Path      string           `json:"path"`
	Edge      string           `json:"edge,omitempty"`
	SSLMode   string           `json:"sslMode"`
	Summary   string           `json:"summary"`
	Verdicts  []Verdict        `json:"verdicts"`
	Modes     []ModePrediction `json:"modes"`
	Origins   []CompactOrigin  `json:"origins"`
	Notes     []string         `json:"notes,omitempty"`
	Error     string           `json:"error,omitempty"`
}

// CompactOrigin is one origin IP's checks as short strings.
type CompactOrigin struct {
	IP     string `json:"ip"`
	Source string `json:"source,omitempty"`
	TCP    string `json:"tcp,omitempty"`   // ":443 open 12ms · :80 refused"
	TLS    string `json:"tls,omitempty"`   // "TLS 1.3 ok" / "handshake failed: …"
	Cert   string `json:"cert,omitempty"`  // "CN … · issuer … · 40d left · Origin CA · strict OK"
	HTTP   string `json:"http,omitempty"`  // ":80 → 301 https://… (loop)"
	HTTPS  string `json:"https,omitempty"` // ":443 → 200 TTFB 0.3s"
	Note   string `json:"note,omitempty"`
}

// Compact digests r for agents.
func (r *Result) Compact(historyID string) Compact {
	c := Compact{HistoryID: historyID, Host: r.Host, Path: r.Path, SSLMode: firstNonEmpty(r.SSLModeLabel, "unknown"),
		Summary: r.Summary(), Verdicts: r.Verdicts, Modes: r.Modes, Origins: []CompactOrigin{}, Notes: r.Notes, Error: r.Error}
	if r.SSLModeSource != "" && r.SSLMode != "" {
		c.SSLMode += " (" + r.SSLModeSource + ")"
	}
	if e := r.Edge; e != nil {
		switch {
		case e.Error != "":
			c.Edge = "error: " + e.Error
		default:
			parts := []string{fmt.Sprint(e.Status)}
			if e.ErrorCode != "" && e.ErrorCode != fmt.Sprint(e.Status) {
				parts = append(parts, "code "+e.ErrorCode)
			}
			parts = append(parts, firstNonEmpty(e.CDN, "no CDN"))
			if e.RayID != "" {
				parts = append(parts, "ray "+e.RayID)
			}
			c.Edge = strings.Join(parts, " · ")
		}
	}
	for _, o := range r.Origins {
		co := CompactOrigin{IP: o.IP, Source: o.Source}
		if o.Cloudflare {
			co.Note = "Cloudflare edge IP — skipped"
			c.Origins = append(c.Origins, co)
			continue
		}
		var tcp []string
		for _, p := range o.TCP {
			s := fmt.Sprintf(":%d %s", p.Port, p.State)
			if p.Open() {
				s += fmt.Sprintf(" %.0fms", p.Ms)
			}
			tcp = append(tcp, s)
		}
		co.TCP = strings.Join(tcp, " · ")
		if t := o.TLS; t != nil {
			switch {
			case t.ClientCertRequired:
				co.TLS = "client certificate required (mTLS)"
			case t.OK:
				co.TLS = strings.TrimSpace(t.Version + " ok " + t.Cipher)
			default:
				co.TLS = "handshake failed: " + t.Error
			}
			if cc := t.Cert; cc != nil {
				bits := []string{cc.Subject, "issuer " + cc.Issuer, daysLeftText(cc.DaysLeft)}
				if cc.OriginCA {
					bits = append(bits, "Cloudflare Origin CA")
				} else if cc.PublicTrusted {
					bits = append(bits, "publicly trusted")
				}
				if cc.ValidForStrict {
					bits = append(bits, "valid for Full (strict)")
				} else {
					bits = append(bits, "fails Full (strict): "+strings.Join(cc.Problems, "; "))
				}
				co.Cert = strings.Join(bits, " · ")
			}
		}
		co.HTTP = httpLine(o.HTTP)
		co.HTTPS = httpLine(o.HTTPS)
		if o.Private {
			co.Note = "private / reserved address"
		}
		c.Origins = append(c.Origins, co)
	}
	return c
}

func httpLine(h *HTTPCheck) string {
	if h == nil {
		return ""
	}
	if !h.Answered() {
		if h.TimedOut {
			return fmt.Sprintf(":%d no response within %.0fs", h.Port, float64(h.CapMs)/1000)
		}
		return fmt.Sprintf(":%d error: %s", h.Port, h.Error)
	}
	s := fmt.Sprintf(":%d → %d", h.Port, h.Status)
	if h.Location != "" {
		s += " " + h.Location
	}
	if h.RedirectsToHTTPS {
		s += " (redirects to HTTPS)"
	}
	return s + fmt.Sprintf(" · TTFB %.2fs", h.TTFBMs/1000)
}
