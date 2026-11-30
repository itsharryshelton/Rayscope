package probe

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// dnskeyRData builds DNSKEY RDATA from presentation-form fields.
func dnskeyRData(t *testing.T, flags uint16, proto, alg uint8, keyB64 string) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		t.Fatal(err)
	}
	rd := binary.BigEndian.AppendUint16(nil, flags)
	return append(append(rd, proto, alg), key...)
}

// Published test vectors: RFC 4034 §5.4 (SHA-1), RFC 4509 §2.3 (SHA-256,
// same key), RFC 6605 §6.1 (ECDSA P-256, Cloudflare's algorithm 13) and §6.2
// (ECDSA P-384 with a SHA-384 digest).
const rfc4034Key = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="
const rfc6605P256 = "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA=="
const rfc6605P384 = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40"

func TestKeyTagAndDSDigest(t *testing.T) {
	cases := []struct {
		name       string
		owner      string
		flags      uint16
		alg        uint8
		key        string
		tag        uint16
		digestType uint8
		digest     string
	}{
		{"RFC 4034 5.4 SHA-1", "dskey.example.com.", 256, 5, rfc4034Key, 60485, 1, "2BB183AF5F22588179A53B0A98631FAD1A292118"},
		{"RFC 4509 2.3 SHA-256", "dskey.example.com", 256, 5, rfc4034Key, 60485, 2, "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"},
		{"RFC 6605 6.1 P-256", "example.net.", 257, 13, rfc6605P256, 55648, 2, "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17"},
		{"RFC 6605 6.2 P-384 SHA-384", "EXAMPLE.net", 257, 14, rfc6605P384, 10771, 4, "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k, err := parseDNSKEY(dnskeyRData(t, c.flags, 3, c.alg, c.key))
			if err != nil {
				t.Fatal(err)
			}
			if k.KeyTag() != c.tag {
				t.Fatalf("key tag %d, want %d", k.KeyTag(), c.tag)
			}
			if !k.ZoneKey() || k.SEP() != (c.flags&1 == 1) {
				t.Fatalf("flags: zone=%v sep=%v", k.ZoneKey(), k.SEP())
			}
			got, err := dsDigest(c.owner, k.RData, c.digestType)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.EqualFold(hex.EncodeToString(got), c.digest) {
				t.Fatalf("digest %X, want %s", got, c.digest)
			}
			want, _ := hex.DecodeString(c.digest)
			m := matchDS(fqdn(c.owner), []dsRecord{{KeyTag: c.tag, Algorithm: c.alg, DigestType: c.digestType, Digest: want}}, []dnskeyRecord{k})
			if m[0].Status != "match" {
				t.Fatalf("matchDS = %s", m[0].Status)
			}
		})
	}
	if _, err := dsDigest("example.net", nil, 3); err == nil {
		t.Fatal("GOST digest should be unsupported")
	}
}

func TestKeyTagRSAMD5(t *testing.T) {
	// Algorithm 1: the tag is the 16 bits before the last octet of the modulus.
	rd := []byte{1, 0, 3, 1, 0xAA, 0xBB, 0x12, 0x34, 0x56}
	if got := keyTag(rd); got != 0x1234 {
		t.Fatalf("got %#x", got)
	}
}

func TestBuildQueryOpts(t *testing.T) {
	cases := []struct {
		o       queryOpts
		flags   uint16
		ednsTTL uint32
	}{
		{queryOpts{RD: true}, 0x0100, 0},
		{queryOpts{RD: true, DO: true}, 0x0100, 0x8000},
		{queryOpts{RD: true, DO: true, CD: true}, 0x0110, 0x8000},
		{queryOpts{DO: true}, 0x0000, 0x8000},
	}
	for _, c := range cases {
		q, id, err := buildQueryOpts("Example.COM.", 48, c.o)
		if err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint16(q) != id {
			t.Fatal("id not in header")
		}
		// Everything after the ID: flags, counts (QD=1, AR=1), the question
		// "Example.COM" DNSKEY IN, then the OPT RR (root, type 41, 1232, TTL, no RDATA).
		want := fmt.Sprintf("%04x", c.flags) + "0001000000000001" +
			"074578616d706c6503434f4d00" + "0030" + "0001" +
			"00" + "0029" + "04d0" + fmt.Sprintf("%08x", c.ednsTTL) + "0000"
		if got := hex.EncodeToString(q[2:]); got != want {
			t.Fatalf("%+v:\n got %s\nwant %s", c.o, got, want)
		}
	}
	if q, _, err := buildQueryOpts(".", 2, queryOpts{}); err != nil || q[12] != 0 {
		t.Fatalf("root query: %v %x", err, q)
	}
	if _, _, err := buildQueryOpts("bad..name", 1, queryOpts{}); err == nil {
		t.Fatal("empty label accepted")
	}
}

// msgBuilder assembles a response for parser tests.
type msgBuilder struct{ b []byte }

func newMsg(id, flags uint16, qname string, qtype uint16, an, ns, ar int) *msgBuilder {
	m := &msgBuilder{}
	for _, v := range []uint16{id, flags, 1, uint16(an), uint16(ns), uint16(ar)} {
		m.b = binary.BigEndian.AppendUint16(m.b, v)
	}
	m.b, _ = appendName(m.b, qname)
	m.b = binary.BigEndian.AppendUint16(m.b, qtype)
	m.b = binary.BigEndian.AppendUint16(m.b, 1)
	return m
}

// rr appends a record whose owner is the question name (pointer to offset 12).
func (m *msgBuilder) rr(typ uint16, ttl uint32, rdata []byte) *msgBuilder {
	m.b = append(m.b, 0xC0, 0x0C)
	m.b = binary.BigEndian.AppendUint16(m.b, typ)
	m.b = binary.BigEndian.AppendUint16(m.b, 1)
	m.b = binary.BigEndian.AppendUint32(m.b, ttl)
	m.b = binary.BigEndian.AppendUint16(m.b, uint16(len(rdata)))
	m.b = append(m.b, rdata...)
	return m
}

func (m *msgBuilder) opt(extRcode uint8, do bool, options []byte) *msgBuilder {
	m.b = append(m.b, 0)
	m.b = binary.BigEndian.AppendUint16(m.b, typeOPT)
	m.b = binary.BigEndian.AppendUint16(m.b, 1232)
	ttl := uint32(extRcode) << 24
	if do {
		ttl |= ednsDO
	}
	m.b = binary.BigEndian.AppendUint32(m.b, ttl)
	m.b = binary.BigEndian.AppendUint16(m.b, uint16(len(options)))
	m.b = append(m.b, options...)
	return m
}

func edeOption(code uint16, text string) []byte {
	o := binary.BigEndian.AppendUint16(nil, ednsEDE)
	o = binary.BigEndian.AppendUint16(o, uint16(2+len(text)))
	o = binary.BigEndian.AppendUint16(o, code)
	return append(o, text...)
}

func rfc6605RRSIG(t *testing.T) []byte {
	t.Helper()
	ts := func(s string) uint32 {
		tm, err := time.Parse(sigTime, s)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(tm.Unix())
	}
	sig, _ := base64.StdEncoding.DecodeString("qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==")
	rd := binary.BigEndian.AppendUint16(nil, 1) // covers A
	rd = append(rd, 13, 3)
	rd = binary.BigEndian.AppendUint32(rd, 3600)
	rd = binary.BigEndian.AppendUint32(rd, ts("20100909100439"))
	rd = binary.BigEndian.AppendUint32(rd, ts("20100812100439"))
	rd = binary.BigEndian.AppendUint16(rd, 55648)
	rd, _ = appendName(rd, "example.net")
	return append(rd, sig...)
}

func TestParseRRSIG(t *testing.T) {
	s, err := parseRRSIG(rfc6605RRSIG(t))
	if err != nil {
		t.Fatal(err)
	}
	if s.TypeCovered != 1 || s.Algorithm != 13 || s.Labels != 3 || s.OrigTTL != 3600 || s.KeyTag != 55648 || s.Signer != "example.net" || len(s.Signature) != 64 {
		t.Fatalf("%+v", s)
	}
	if s.Expiration.Format(sigTime) != "20100909100439" || s.Inception.Format(sigTime) != "20100812100439" {
		t.Fatalf("times %s %s", s.Expiration, s.Inception)
	}
	got := formatDNSSEC(typeRRSIG, rfc6605RRSIG(t))
	if !strings.HasPrefix(got, "A 13 3 3600 20100909100439 20100812100439 55648 example.net. qx6wLYqm") {
		t.Fatalf("format: %s", got)
	}
	if _, err := parseRRSIG([]byte{0, 1, 13}); err == nil {
		t.Fatal("short RRSIG accepted")
	}
}

func TestParseReplyDNSSECSections(t *testing.T) {
	key := dnskeyRData(t, 257, 3, 13, rfc6605P256)
	ds, _ := hex.DecodeString("d980" + "0d" + "02" + "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17")
	nsRData := append([]byte{3, 'n', 's', '1'}, 0xC0, 0x0C) // ns1.<qname> via a compression pointer
	// QR AA RD RA AD, NOERROR; answer DNSKEY + RRSIG, authority NS, OPT with DO and an EDE.
	m := newMsg(0xBEEF, 0x8000|hdrAA|hdrRD|0x0080|hdrAD, "example.net", typeDNSKEY, 2, 2, 1).
		rr(typeDNSKEY, 3600, key).rr(typeRRSIG, 3600, rfc6605RRSIG(t)).
		rr(2, 86400, nsRData).rr(typeDS, 86400, ds).
		opt(0, true, edeOption(3, "served stale"))
	r, err := parseReply(m.b, 0xBEEF)
	if err != nil {
		t.Fatal(err)
	}
	if r.RCode != "NOERROR" || !r.AA || !r.AD || r.TC {
		t.Fatalf("header: %+v", r)
	}
	if len(r.Answer) != 2 || len(r.Authority) != 2 || len(r.Additional) != 0 {
		t.Fatalf("sections %d/%d/%d", len(r.Answer), len(r.Authority), len(r.Additional))
	}
	if a := r.Answer[0]; a.Type != "DNSKEY" || a.Name != "example.net" || a.TTL != 3600 || !strings.Contains(a.Data, "KSK, key tag 55648, ECDSAP256SHA256") {
		t.Fatalf("dnskey rr: %+v", a)
	}
	if k, err := parseDNSKEY(r.Answer[0].RData); err != nil || k.KeyTag() != 55648 {
		t.Fatalf("dnskey rdata: %v %d", err, k.KeyTag())
	}
	if r.Answer[1].Type != "RRSIG" || !strings.HasPrefix(r.Answer[1].Data, "A 13 3 3600") {
		t.Fatalf("rrsig rr: %+v", r.Answer[1])
	}
	if ns := r.Authority[0]; ns.Type != "NS" || ns.Data != "ns1.example.net" {
		t.Fatalf("ns rr: %+v", ns)
	}
	if d := r.Authority[1]; d.Type != "DS" || d.Data != "55680 13 2 B4C8C1FE2E7477127B27115656AD6256F424625BF5C1E2770CE6D6E37DF61D17" {
		t.Fatalf("ds rr: %+v", d)
	}
	if len(r.EDE) != 1 || r.EDE[0] != "EDE 3 (Stale Answer): served stale" {
		t.Fatalf("ede: %q", r.EDE)
	}

	// SERVFAIL with an Extended DNS Error, as 1.1.1.1 returns for a broken chain;
	// plus an extended RCODE (BADVERS = 16) carried in the OPT TTL.
	sf := newMsg(7, 0x8000|hdrRD|0x0080|2, "broken.test", 6, 0, 0, 1).opt(0, true, edeOption(9, "no SEP matching the DS found for broken.test."))
	r, err = parseReply(sf.b, 7)
	if err != nil {
		t.Fatal(err)
	}
	if r.RCode != "SERVFAIL" || len(r.EDE) != 1 || !strings.HasPrefix(r.EDE[0], "EDE 9 (DNSKEY Missing): no SEP") {
		t.Fatalf("servfail: %+v", r)
	}
	bv := newMsg(8, 0x8000, "x.test", 1, 0, 0, 1).opt(1, false, nil)
	if r, err := parseReply(bv.b, 8); err != nil || r.RCode != "RCODE16" {
		t.Fatalf("extended rcode: %v %+v", err, r)
	}
	if _, err := parseReply(m.b, 1); err == nil {
		t.Fatal("id mismatch accepted")
	}
	if _, err := parseReply(m.b[:len(m.b)-5], 0xBEEF); err == nil {
		t.Fatal("truncated message accepted without TC")
	}
}

// compactNSEC is NSEC RDATA in the shape 1.1.1.1 returns for a nonexistent
// name in a Cloudflare-signed zone (RFC 9824 compact denial), with the name
// replaced: next name "\000.rayscope-smoke-does-not-exist.example.com",
// types RRSIG NSEC NXNAME.
const compactNSEC = "01001d72617973636f70652d736d6f6b652d646f65732d6e6f742d6578697374076578616d706c6503636f6d0000110000000000030000000000000000000080"

func TestCompactDenial(t *testing.T) {
	rd, _ := hex.DecodeString(compactNSEC)
	for typ, want := range map[uint16]bool{typeNXNAME: true, typeRRSIG: true, 47: true, 1: false, 28: false, 129: false, 1000: false} {
		if got := nsecHasType(rd, typ); got != want {
			t.Errorf("type %d: %v, want %v", typ, got, want)
		}
	}
	name := "rayscope-smoke-does-not-exist.example.com"
	nsec := dnsRR{Name: name, Type: "NSEC", RData: rd}
	cases := []struct {
		name string
		r    dnsReply
		want bool
	}{
		{"compact denial", dnsReply{RCode: "NOERROR", Authority: []dnsRR{nsec}}, true},
		{"NXDOMAIN", dnsReply{RCode: "NXDOMAIN"}, true},
		{"plain NODATA", dnsReply{RCode: "NOERROR"}, false},
		{"NSEC for another name", dnsReply{RCode: "NOERROR", Authority: []dnsRR{{Name: "other.example.com", Type: "NSEC", RData: rd}}}, false},
		{"SERVFAIL", dnsReply{RCode: "SERVFAIL", Authority: []dnsRR{nsec}}, false},
	}
	for _, c := range cases {
		if got := c.r.denies(strings.ToUpper(name) + "."); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if nsecHasType([]byte{0x05, 'a'}, 1) {
		t.Error("malformed NSEC")
	}
}

func TestFormatDSAndDNSKEY(t *testing.T) {
	ds := []byte{0x09, 0x43, 13, 2, 0xAB, 0xCD}
	if got := formatDNSSEC(typeDS, ds); got != "2371 13 2 ABCD" {
		t.Fatalf("ds: %s", got)
	}
	k := dnskeyRData(t, 256, 3, 13, rfc6605P256)
	if got := formatDNSSEC(typeDNSKEY, k); !strings.HasPrefix(got, "256 3 13 GojIhhXU") || !strings.HasSuffix(got, "ZSK, key tag 55647, ECDSAP256SHA256") {
		t.Fatalf("dnskey: %s", got)
	}
	if formatDNSSEC(typeDS, []byte{1}) != "" {
		t.Fatal("short DS formatted")
	}
}
