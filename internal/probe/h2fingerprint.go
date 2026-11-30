package probe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2/hpack"
)

// h2Capture keeps the first plaintext bytes written on an HTTP/2
// connection (preface, SETTINGS, WINDOW_UPDATE, first HEADERS) so the
// fingerprint of what was really sent can be reported.
type h2Capture struct {
	mu      sync.Mutex
	buf     []byte
	stopped bool
}

const h2CaptureMax = 32 << 10

func (h *h2Capture) add(p []byte) {
	h.mu.Lock()
	if !h.stopped && len(h.buf) < h2CaptureMax {
		h.buf = append(h.buf, p[:min(len(p), h2CaptureMax-len(h.buf))]...)
	}
	h.mu.Unlock()
}

func (h *h2Capture) stop() {
	h.mu.Lock()
	h.stopped, h.buf = true, nil
	h.mu.Unlock()
}

func (h *h2Capture) fingerprint() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return akamaiH2(h.buf)
}

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// akamaiH2 renders the Akamai HTTP/2 fingerprint
// (SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order) of a client's
// first bytes, or "" until the first HEADERS frame has been written.
func akamaiH2(b []byte) string {
	if !bytes.HasPrefix(b, []byte(h2Preface)) {
		return ""
	}
	b = b[len(h2Preface):]
	var settings, prios []string
	wu := "00"
	for len(b) >= 9 {
		n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		typ, flags := b[3], b[4]
		sid := binary.BigEndian.Uint32(b[5:9]) & 0x7fffffff
		if len(b) < 9+n {
			return ""
		}
		p := b[9 : 9+n]
		b = b[9+n:]
		switch typ {
		case 0x4: // SETTINGS
			if flags&0x1 == 0 {
				for i := 0; i+6 <= len(p); i += 6 {
					settings = append(settings, fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(p[i:]), binary.BigEndian.Uint32(p[i+2:])))
				}
			}
		case 0x8: // WINDOW_UPDATE
			if sid == 0 && len(p) >= 4 {
				wu = strconv.FormatUint(uint64(binary.BigEndian.Uint32(p)&0x7fffffff), 10)
			}
		case 0x2: // PRIORITY
			if len(p) >= 5 {
				dep := binary.BigEndian.Uint32(p)
				prios = append(prios, fmt.Sprintf("%d:%d:%d:%d", sid, dep>>31, dep&0x7fffffff, int(p[4])+1))
			}
		case 0x1: // HEADERS
			frag := p
			if flags&0x8 != 0 && len(frag) > 0 { // PADDED
				pad := int(frag[0])
				if 1+pad > len(frag) {
					return ""
				}
				frag = frag[1 : len(frag)-pad]
			}
			if flags&0x20 != 0 && len(frag) >= 5 { // PRIORITY
				frag = frag[5:]
			}
			var order []string
			dec := hpack.NewDecoder(65536, func(f hpack.HeaderField) {
				if strings.HasPrefix(f.Name, ":") && len(f.Name) > 1 {
					order = append(order, f.Name[1:2])
				}
			})
			_, _ = dec.Write(frag)
			pr := "0"
			if len(prios) > 0 {
				pr = strings.Join(prios, ",")
			}
			return strings.Join(settings, ";") + "|" + wu + "|" + pr + "|" + strings.Join(order, ",")
		}
	}
	return ""
}
