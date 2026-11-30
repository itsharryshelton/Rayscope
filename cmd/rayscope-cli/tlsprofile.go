package main

import (
	"fmt"
	"strings"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// printTLSProfiles lists the --tls-profile values.
func printTLSProfiles() {
	fmt.Println()
	fmt.Println(dim("TLS profiles (--tls-profile; browser profiles only for the active customer's zones)"))
	for _, p := range probe.TLSProfiles {
		fmt.Printf("%-12s %s\n", bold(p.Key), p.Label+dim(" · "+p.Hello))
	}
}

// clientLine summarises the ClientHello that was sent.
func clientLine(fp *probe.ClientFingerprint) string {
	parts := []string{fp.Profile + dim(" ("+fp.Library+")")}
	if fp.JA4 != "" {
		parts = append(parts, "JA4 "+orange(fp.JA4))
	}
	if fp.JA3Hash != "" {
		parts = append(parts, "JA3 "+fp.JA3Hash)
	}
	if fp.HTTP2 != "" {
		parts = append(parts, dim("h2 "+fp.HTTP2))
	}
	if fp.Note != "" {
		parts = append(parts, dim(fp.Note))
	}
	return strings.Join(parts, " · ")
}

// h3TimingNote explains HTTP/3 timings: the QUIC handshake is one phase.
func h3TimingNote(proto string) string {
	if proto != "HTTP/3" {
		return ""
	}
	return dim("  (connect = QUIC handshake incl. TLS)")
}

// matrixLabelWidth fits the client column to labels such as
// "Chrome + browser headers · TLS chrome".
func matrixLabelWidth(rows []probe.MatrixRow) int {
	w := 26
	for _, r := range rows {
		w = max(w, min(len([]rune(r.Label)), 44))
	}
	return w
}
