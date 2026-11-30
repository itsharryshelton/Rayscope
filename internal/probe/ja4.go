package probe

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ClientFingerprint describes the client side of a TLS connection as
// fingerprinting systems (Cloudflare Bot Management included) see it: the
// JA4 / JA3 of the ClientHello this tool actually sent and, for HTTP/2 over a
// browser TLS profile, the Akamai-style HTTP/2 fingerprint.
type ClientFingerprint struct {
	Profile string `json:"profile"`           // go | chrome | firefox | safari | ios | edge
	Library string `json:"library,omitempty"` // what built the ClientHello
	JA4     string `json:"ja4,omitempty"`     // FoxIO JA4 (TLS client); compare with cf.bot_management.ja4
	JA4R    string `json:"ja4r,omitempty"`    // JA4_r: the same, unhashed (sorted lists)
	JA3     string `json:"ja3,omitempty"`     // JA3 string (extensions in the order sent)
	JA3Hash string `json:"ja3Hash,omitempty"` // MD5 of the JA3 string
	HTTP2   string `json:"http2,omitempty"`   // Akamai HTTP/2 fingerprint of what was sent, when captured
	Note    string `json:"note,omitempty"`
}

// clientHello is the parsed subset of a ClientHello that fingerprints use.
type clientHello struct {
	legacyVersion uint16
	ciphers       []uint16
	extensions    []uint16 // in the order sent
	versions      []uint16 // supported_versions
	groups        []uint16 // supported_groups
	pointFormats  []uint8
	sigAlgs       []uint16
	alpn          []string
	hasSNI        bool
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// parseClientHello parses a TLS handshake message (type 1, 3-byte length,
// body), as found in the first TLS record(s) or QUIC CRYPTO frames.
func parseClientHello(msg []byte) (*clientHello, error) {
	if len(msg) < 4 || msg[0] != 1 {
		return nil, errors.New("not a ClientHello")
	}
	n := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if len(msg) < 4+n {
		return nil, errors.New("truncated ClientHello")
	}
	r := reader(msg[4 : 4+n])
	ch := &clientHello{}
	var ok bool
	if ch.legacyVersion, ok = r.u16(); !ok {
		return nil, errors.New("short ClientHello")
	}
	if !r.skip(32) {
		return nil, errors.New("short random")
	}
	if _, ok = r.vec8(); !ok {
		return nil, errors.New("bad session id")
	}
	cs, ok := r.vec16()
	if !ok || len(cs)%2 != 0 {
		return nil, errors.New("bad cipher suites")
	}
	for i := 0; i+1 < len(cs); i += 2 {
		ch.ciphers = append(ch.ciphers, binary.BigEndian.Uint16(cs[i:]))
	}
	if _, ok = r.vec8(); !ok {
		return nil, errors.New("bad compression methods")
	}
	if len(r) == 0 {
		return ch, nil // no extensions (SSLv3-style hello)
	}
	exts, ok := r.vec16()
	if !ok {
		return nil, errors.New("bad extensions block")
	}
	er := reader(exts)
	for len(er) > 0 {
		typ, ok1 := er.u16()
		data, ok2 := er.vec16()
		if !ok1 || !ok2 {
			return nil, errors.New("bad extension")
		}
		ch.extensions = append(ch.extensions, typ)
		d := reader(data)
		switch typ {
		case 0x0000:
			ch.hasSNI = true
		case 0x000a: // supported_groups
			if l, ok := d.vec16(); ok {
				ch.groups = u16s(l)
			}
		case 0x000b: // ec_point_formats
			if l, ok := d.vec8(); ok {
				ch.pointFormats = append([]uint8(nil), l...)
			}
		case 0x000d: // signature_algorithms
			if l, ok := d.vec16(); ok {
				ch.sigAlgs = u16s(l)
			}
		case 0x0010: // ALPN
			if l, ok := d.vec16(); ok {
				lr := reader(l)
				for len(lr) > 0 {
					p, ok := lr.vec8()
					if !ok {
						break
					}
					ch.alpn = append(ch.alpn, string(p))
				}
			}
		case 0x002b: // supported_versions (client form: 1-byte length)
			if l, ok := d.vec8(); ok {
				ch.versions = u16s(l)
			}
		}
	}
	return ch, nil
}

type reader []byte

func (r *reader) u16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*r)
	*r = (*r)[2:]
	return v, true
}

func (r *reader) skip(n int) bool {
	if len(*r) < n {
		return false
	}
	*r = (*r)[n:]
	return true
}

func (r *reader) vec8() ([]byte, bool) {
	if len(*r) < 1 {
		return nil, false
	}
	n := int((*r)[0])
	if len(*r) < 1+n {
		return nil, false
	}
	v := (*r)[1 : 1+n]
	*r = (*r)[1+n:]
	return v, true
}

func (r *reader) vec16() ([]byte, bool) {
	if len(*r) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(*r))
	if len(*r) < 2+n {
		return nil, false
	}
	v := (*r)[2 : 2+n]
	*r = (*r)[2+n:]
	return v, true
}

func u16s(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out
}

func noGREASE(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func hex4(in []uint16) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = fmt.Sprintf("%04x", v)
	}
	return out
}

func decs(in []uint16) string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strconv.Itoa(int(v))
	}
	return strings.Join(out, "-")
}

func sha12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// ja4Version maps a TLS version to JA4's two characters.
func ja4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

// ja4ALPN is the first and last character of the first ALPN value, or the
// first and last hex digit when either byte isn't alphanumeric; "00" if none.
func ja4ALPN(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	a := alpn[0]
	if !isAlnum(a[0]) || !isAlnum(a[len(a)-1]) {
		h := hex.EncodeToString([]byte(a))
		return h[:1] + h[len(h)-1:]
	}
	return a[:1] + a[len(a)-1:]
}

func count2(n int) string {
	if n > 99 {
		n = 99
	}
	return fmt.Sprintf("%02d", n)
}

// ja4 computes JA4 and JA4_r (FoxIO spec, TLS client). transport is 't'
// (TLS over TCP) or 'q' (QUIC).
func (ch *clientHello) ja4(transport byte) (ja4, raw string) {
	version := ch.legacyVersion
	if vs := noGREASE(ch.versions); len(vs) > 0 {
		version = vs[0]
		for _, v := range vs {
			if v > version {
				version = v
			}
		}
	}
	sni := "i"
	if ch.hasSNI {
		sni = "d"
	}
	ciphers := noGREASE(ch.ciphers)
	exts := noGREASE(ch.extensions)
	a := string(transport) + ja4Version(version) + sni + count2(len(ciphers)) + count2(len(exts)) + ja4ALPN(ch.alpn)

	cs := hex4(ciphers)
	sort.Strings(cs)
	var es []string
	for _, e := range exts {
		if e != 0x0000 && e != 0x0010 {
			es = append(es, fmt.Sprintf("%04x", e))
		}
	}
	sort.Strings(es)
	sigs := hex4(noGREASE(ch.sigAlgs))

	bRaw := strings.Join(cs, ",")
	cRaw := strings.Join(es, ",")
	if len(sigs) > 0 {
		cRaw += "_" + strings.Join(sigs, ",")
	}
	b, c := "000000000000", "000000000000"
	if len(cs) > 0 {
		b = sha12(bRaw)
	}
	if len(es) > 0 {
		c = sha12(cRaw)
	}
	return a + "_" + b + "_" + c, a + "_" + bRaw + "_" + cRaw
}

// ja3 returns the JA3 string and its MD5 (GREASE removed, extensions in the
// order sent).
func (ch *clientHello) ja3() (string, string) {
	pf := make([]string, len(ch.pointFormats))
	for i, p := range ch.pointFormats {
		pf[i] = strconv.Itoa(int(p))
	}
	s := strings.Join([]string{
		strconv.Itoa(int(ch.legacyVersion)),
		decs(noGREASE(ch.ciphers)),
		decs(noGREASE(ch.extensions)),
		decs(noGREASE(ch.groups)),
		strings.Join(pf, "-"),
	}, ",")
	sum := md5.Sum([]byte(s))
	return s, hex.EncodeToString(sum[:])
}

// fingerprintHello computes the client fingerprints of a ClientHello
// handshake message. transport is 't' for TCP or 'q' for QUIC.
func fingerprintHello(msg []byte, transport byte, profile, library string) *ClientFingerprint {
	fp := &ClientFingerprint{Profile: profile, Library: library}
	ch, err := parseClientHello(msg)
	if err != nil {
		fp.Note = "ClientHello not captured: " + err.Error()
		return fp
	}
	fp.JA4, fp.JA4R = ch.ja4(transport)
	if transport == 't' {
		fp.JA3, fp.JA3Hash = ch.ja3()
	}
	return fp
}

// helloCapture wraps a client net.Conn and keeps a copy of the bytes written
// until the first handshake message (the ClientHello) is complete.
type helloCapture struct {
	net.Conn
	mu   sync.Mutex
	buf  []byte
	done bool
	msg  []byte
}

func newHelloCapture(c net.Conn) *helloCapture { return &helloCapture{Conn: c} }

func (h *helloCapture) Write(p []byte) (int, error) {
	h.mu.Lock()
	if !h.done {
		h.buf = append(h.buf, p...)
		if msg, ok, bad := helloFromRecords(h.buf); ok || bad || len(h.buf) > 64<<10 {
			h.msg, h.done, h.buf = msg, true, nil
		}
	}
	h.mu.Unlock()
	return h.Conn.Write(p)
}

// hello returns the captured ClientHello handshake message, if any.
func (h *helloCapture) hello() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.done {
		if msg, ok, _ := helloFromRecords(h.buf); ok {
			return msg
		}
		return nil
	}
	return h.msg
}

// helloFromRecords reassembles the first handshake message from TLS records.
// ok reports a complete message; bad reports bytes that aren't TLS handshake
// records at all.
func helloFromRecords(b []byte) (msg []byte, ok, bad bool) {
	var hs []byte
	for len(b) >= 5 {
		if b[0] != 22 { // handshake
			return nil, false, len(hs) == 0
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+n {
			break
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
		if len(hs) >= 4 {
			want := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if len(hs) >= want {
				return hs[:want], true, false
			}
		}
	}
	return nil, false, false
}
