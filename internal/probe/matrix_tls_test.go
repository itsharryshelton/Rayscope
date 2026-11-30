package probe

import (
	"strings"
	"testing"
)

func TestTLSProfileFlags(t *testing.T) {
	row := func(ua, tls string, status int, blocked bool, err string) MatrixRow {
		r := MatrixRow{Label: ua + " · TLS " + tls, UAKey: ua, Method: "GET", HTTPVersion: "auto", TLSProfile: tls, Status: status, Error: err}
		if blocked {
			r.Block = &BlockInfo{Blocked: true, Kind: "Managed challenge"}
		}
		return r
	}
	cases := []struct {
		name string
		rows []MatrixRow
		want []string // substrings, in order, of the flag texts
	}{
		{"single profile", []MatrixRow{row("chrome", "go", 200, false, "")}, nil},
		{"fingerprint decides", []MatrixRow{
			row("chrome-full", "go", 403, true, ""), row("chrome-full", "chrome", 200, false, ""),
			row("curl", "go", 403, true, ""), row("curl", "chrome", 403, true, ""),
		}, []string{"keying on the TLS/HTTP2 fingerprint", "chrome-full: TLS go → 403 Managed challenge, TLS chrome → 200"}},
		{"no difference", []MatrixRow{
			row("chrome-full", "go", 200, false, ""), row("chrome-full", "chrome", 200, false, ""),
		}, []string{"made no difference"}},
		{"refused rows are not a difference", []MatrixRow{
			row("chrome-full", "go", 200, false, ""), row("chrome-full", "chrome", 0, false, ErrBrowserTLSScope.Error()),
		}, []string{"1 browser-TLS-profile variant(s) refused"}},
	}
	for _, c := range cases {
		fs := tlsProfileFlags(c.rows)
		if len(fs) != len(c.want) {
			t.Errorf("%s: flags %+v, want %d", c.name, fs, len(c.want))
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(fs[i].Text, w) {
				t.Errorf("%s: flag %d = %q, want %q", c.name, i, fs[i].Text, w)
			}
		}
	}
}
