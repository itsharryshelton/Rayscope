package probe

import (
	"crypto/tls"
	"encoding/binary"
	"strings"
	"testing"
)

// helloFixture describes a ClientHello to encode byte by byte.
type helloFixture struct {
	version  uint16
	ciphers  []uint16
	exts     []uint16 // extension order; bodies come from the fields below
	sni      string
	alpn     []string
	versions []uint16
	groups   []uint16
	points   []uint8
	sigs     []uint16
}

func u16be(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }

func vec16(b []byte) []byte { return append(u16be(uint16(len(b))), b...) }

func list16(vs []uint16) []byte {
	var b []byte
	for _, v := range vs {
		b = append(b, u16be(v)...)
	}
	return b
}

// encode builds a ClientHello handshake message (type, 3-byte length, body).
func (f helloFixture) encode() []byte {
	var body []byte
	body = append(body, u16be(f.version)...)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 32)                  // session id length
	body = append(body, make([]byte, 32)...) // session id
	body = append(body, vec16(list16(f.ciphers))...)
	body = append(body, 1, 0) // compression: null
	var exts []byte
	for _, e := range f.exts {
		var d []byte
		switch e {
		case 0x0000:
			name := append([]byte{0}, vec16([]byte(f.sni))...)
			d = vec16(name)
		case 0x000a:
			d = vec16(list16(f.groups))
		case 0x000b:
			d = append([]byte{byte(len(f.points))}, f.points...)
		case 0x000d:
			d = vec16(list16(f.sigs))
		case 0x0010:
			var l []byte
			for _, p := range f.alpn {
				l = append(l, byte(len(p)))
				l = append(l, p...)
			}
			d = vec16(l)
		case 0x002b:
			v := list16(f.versions)
			d = append([]byte{byte(len(v))}, v...)
		case 0x0015: // padding
			d = make([]byte, 7)
		}
		exts = append(exts, u16be(e)...)
		exts = append(exts, vec16(d)...)
	}
	body = append(body, vec16(exts)...)
	return append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// The worked example in the FoxIO JA4 technical details: a Chrome hello
// whose JA4 is t13d1516h2_8daaf6152771_e5627efa2ab1. GREASE values are
// sprinkled in (as Chrome sends them) and must be ignored.
var foxioChrome = helloFixture{
	version: 0x0303,
	ciphers: []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
	exts: []uint16{0x0a0a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
		0x002d, 0x002b, 0x001b, 0x0015, 0x4469, 0x1a1a},
	sni:      "example.com",
	alpn:     []string{"h2", "http/1.1"},
	versions: []uint16{0x3a3a, 0x0304, 0x0303},
	groups:   []uint16{0x4a4a, 0x001d, 0x0017, 0x0018},
	points:   []uint8{0},
	sigs:     []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
}

func TestJA4FoxIOExample(t *testing.T) {
	ch, err := parseClientHello(foxioChrome.encode())
	if err != nil {
		t.Fatal(err)
	}
	ja4, raw := ch.ja4('t')
	if want := "t13d1516h2_8daaf6152771_e5627efa2ab1"; ja4 != want {
		t.Errorf("JA4 = %s, want %s", ja4, want)
	}
	wantRaw := "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_" +
		"0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
	if raw != wantRaw {
		t.Errorf("JA4_r = %s\nwant    %s", raw, wantRaw)
	}
	// JA3 keeps the order sent and drops GREASE (checked by hand against the fixture).
	ja3, _ := ch.ja3()
	wantJA3 := "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," +
		"0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21-17513,29-23-24,0"
	if ja3 != wantJA3 {
		t.Errorf("JA3 = %s\nwant  %s", ja3, wantJA3)
	}
	if q, _ := ch.ja4('q'); !strings.HasPrefix(q, "q13d1516h2_") {
		t.Errorf("QUIC JA4 = %s", q)
	}
}

// The example in the Salesforce JA3 README hashes to
// ada70206e40642a3e4461f35503241d5.
func TestJA3ReadmeExample(t *testing.T) {
	f := helloFixture{
		version: 0x0301,
		ciphers: []uint16{47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4},
		exts:    []uint16{0x0000, 0x000a, 0x000b},
		sni:     "example.org",
		groups:  []uint16{23, 24, 25},
		points:  []uint8{0},
	}
	ch, err := parseClientHello(f.encode())
	if err != nil {
		t.Fatal(err)
	}
	s, h := ch.ja3()
	if s != "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0" || h != "ada70206e40642a3e4461f35503241d5" {
		t.Errorf("JA3 = %s %s", s, h)
	}
	// TLS 1.0, no ALPN, no signature algorithms.
	ja4, raw := ch.ja4('t')
	if !strings.HasPrefix(ja4, "t10d120300_") || !strings.HasSuffix(raw, "_000a,000b") {
		t.Errorf("JA4 = %s (%s)", ja4, raw)
	}
}

func TestJA4Fields(t *testing.T) {
	cases := []struct {
		name string
		f    helloFixture
		want string // JA4 a-part
	}{
		{"ip, no sni", helloFixture{version: 0x0303, ciphers: []uint16{0x1301}, exts: []uint16{0x002b, 0x0010}, versions: []uint16{0x0304}, alpn: []string{"http/1.1"}}, "t13i0102h1"},
		{"tls12 no versions ext", helloFixture{version: 0x0303, ciphers: []uint16{0xc02f}, exts: []uint16{0x0000}, sni: "a.b"}, "t12d010100"},
		{"empty alpn list", helloFixture{version: 0x0303, ciphers: []uint16{0xc02f}, exts: []uint16{0x0010}}, "t12i010100"},
	}
	for _, c := range cases {
		ch, err := parseClientHello(c.f.encode())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got, _ := ch.ja4('t'); !strings.HasPrefix(got, c.want+"_") {
			t.Errorf("%s: JA4 %s, want prefix %s", c.name, got, c.want)
		}
	}
	empty := helloFixture{version: 0x0303}
	ch, _ := parseClientHello(empty.encode())
	if got, _ := ch.ja4('t'); got != "t12i000000_000000000000_000000000000" {
		t.Errorf("empty hello JA4 = %s", got)
	}
}

func TestJA4ALPN(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"h2", "h2"}, {"http/1.1", "h1"}, {"h3", "h3"}, {"", "00"}, {"x", "xx"},
		{"\xab", "ab"}, {"\xab\xcd", "ad"}, {"\x30\xab", "3b"}, {"\x30\x31\xab\xcd", "3d"}, {"\x30\xab\x31", "01"},
	}
	for _, c := range cases {
		if got := ja4ALPN([]string{c.in}); got != c.want {
			t.Errorf("ja4ALPN(%q) = %s, want %s", c.in, got, c.want)
		}
	}
	if ja4ALPN(nil) != "00" {
		t.Error("no ALPN should be 00")
	}
}

func TestGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		if !isGREASE(v) {
			t.Errorf("%04x should be GREASE", v)
		}
	}
	for _, v := range []uint16{0x0a1a, 0x1301, 0x0000} {
		if isGREASE(v) {
			t.Errorf("%04x is not GREASE", v)
		}
	}
}

// records wraps a handshake message in TLS records of at most n bytes.
func records(msg []byte, n int) []byte {
	var out []byte
	for len(msg) > 0 {
		k := min(n, len(msg))
		out = append(out, 22, 3, 1)
		out = binary.BigEndian.AppendUint16(out, uint16(k))
		out = append(out, msg[:k]...)
		msg = msg[k:]
	}
	return out
}

func TestHelloFromRecords(t *testing.T) {
	msg := foxioChrome.encode()
	for _, size := range []int{16384, 100, 7} {
		b := records(msg, size)
		got, ok, bad := helloFromRecords(b)
		if !ok || bad || string(got) != string(msg) {
			t.Errorf("record size %d: ok=%v bad=%v len=%d", size, ok, bad, len(got))
		}
		if _, ok, _ := helloFromRecords(b[:len(b)-1]); ok {
			t.Errorf("record size %d: truncated input reported complete", size)
		}
	}
	if _, _, bad := helloFromRecords([]byte("CONNECT example.com:443 HTTP/1.1\r\n")); !bad {
		t.Error("non-TLS bytes should be reported as bad")
	}
}

// ja4FromInfo computes JA4 from what crypto/tls's server parsed out of a
// ClientHello: an independent parser to cross-check ours against.
func ja4FromInfo(chi *tls.ClientHelloInfo, transport byte) string {
	ch := &clientHello{legacyVersion: 0x0303, ciphers: chi.CipherSuites, extensions: chi.Extensions,
		versions: chi.SupportedVersions, alpn: chi.SupportedProtos}
	for _, e := range chi.Extensions {
		if e == 0 {
			ch.hasSNI = true
		}
	}
	for _, s := range chi.SignatureSchemes {
		ch.sigAlgs = append(ch.sigAlgs, uint16(s))
	}
	ja4, _ := ch.ja4(transport)
	return ja4
}
