package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// DNSSEC and EDNS0 support for the wire client: query flags (RD, CD, DO), full
// response parsing (every section, the AA/AD bits, the extended RCODE and RFC
// 8914 Extended DNS Errors), and the DS / DNSKEY / RRSIG record types with RFC
// 4034 key tags and DS digests.

// queryOpts are the header and EDNS0 flags of a query.
type queryOpts struct {
	RD bool // recursion desired: set for resolvers, clear for authoritative servers
	DO bool // EDNS0 DNSSEC OK: ask for RRSIGs
	CD bool // checking disabled: a validating resolver answers even if validation fails
}

const (
	hdrRD  = 0x0100
	hdrTC  = 0x0200
	hdrAA  = 0x0400
	hdrAD  = 0x0020
	hdrCD  = 0x0010
	ednsDO = 0x8000 // DO bit in the OPT RR's TTL field

	typeOPT    = 41
	typeDS     = 43
	typeRRSIG  = 46
	typeDNSKEY = 48
	ednsEDE    = 15 // Extended DNS Error option code
)

// appendName appends name in uncompressed wire form. "" and "." are the root.
func appendName(msg []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 {
				return nil, fmt.Errorf("invalid name %q", name)
			}
			msg = append(msg, byte(len(label)))
			msg = append(msg, label...)
		}
	}
	return append(msg, 0), nil
}

// buildQueryOpts builds a query for name/qtype with an EDNS0 OPT RR
// (UDP payload 1232) carrying the DO bit when asked.
func buildQueryOpts(name string, qtype uint16, o queryOpts) ([]byte, uint16, error) {
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	var flags uint16
	if o.RD {
		flags |= hdrRD
	}
	if o.CD {
		flags |= hdrCD
	}
	msg := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], flags)
	binary.BigEndian.PutUint16(msg[4:], 1)  // QDCOUNT
	binary.BigEndian.PutUint16(msg[10:], 1) // ARCOUNT (OPT)
	msg, err := appendName(msg, name)
	if err != nil {
		return nil, 0, err
	}
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	// OPT RR: root owner, type 41, class = UDP payload size, TTL = ext-rcode|version|flags
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, typeOPT)
	msg = binary.BigEndian.AppendUint16(msg, 1232)
	var ttl uint32
	if o.DO {
		ttl = ednsDO
	}
	msg = binary.BigEndian.AppendUint32(msg, ttl)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	return msg, id, nil
}

// readRR reads one resource record starting at off.
func readRR(msg []byte, off int) (wireRR, int, error) {
	name, n, err := readName(msg, off)
	if err != nil {
		return wireRR{}, 0, err
	}
	if n+10 > len(msg) {
		return wireRR{}, 0, errors.New("rr header out of range")
	}
	typ := binary.BigEndian.Uint16(msg[n:])
	ttl := binary.BigEndian.Uint32(msg[n+4:])
	rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
	start := n + 10
	if start+rdlen > len(msg) {
		return wireRR{}, 0, errors.New("rdata out of range")
	}
	return wireRR{name: name, typ: typ, ttl: ttl, rdata: msg[start : start+rdlen], off: start}, start + rdlen, nil
}

// dnsReply is a parsed response, independent of the wire buffer.
type dnsReply struct {
	RCode      string // NOERROR, NXDOMAIN, SERVFAIL, … including EDNS extended bits
	AA, AD, TC bool
	Answer     []dnsRR
	Authority  []dnsRR
	Additional []dnsRR // OPT is consumed, not listed
	EDE        []string
}

// dnsRR is one record in presentation form plus its raw RDATA. RData is only
// meaningful for types whose RDATA has no compressed names (A, AAAA, DS,
// DNSKEY, RRSIG, CAA); Data is always decoded.
type dnsRR struct {
	Name  string
	Type  string
	TTL   uint32
	Data  string
	RData []byte
}

func rcodeName(rc int) string {
	if s, ok := dnsRcodes[rc]; ok {
		return s
	}
	if rc == 9 {
		return "NOTAUTH"
	}
	return fmt.Sprintf("RCODE%d", rc)
}

// parseReply parses every section of a response. A truncated (TC) response
// that ends early is returned as far as it parsed, since the caller retries
// over TCP.
func parseReply(msg []byte, id uint16) (*dnsReply, error) {
	if len(msg) < 12 {
		return nil, errors.New("short response")
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return nil, errors.New("id mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	r := &dnsReply{AA: flags&hdrAA != 0, AD: flags&hdrAD != 0, TC: flags&hdrTC != 0}
	rcode := int(flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	counts := []int{int(binary.BigEndian.Uint16(msg[6:])), int(binary.BigEndian.Uint16(msg[8:])), int(binary.BigEndian.Uint16(msg[10:]))}
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = n + 4
	}
	sections := []*[]dnsRR{&r.Answer, &r.Authority, &r.Additional}
	for si, n := range counts {
		for i := 0; i < n; i++ {
			rr, next, err := readRR(msg, off)
			if err != nil {
				if r.TC {
					r.RCode = rcodeName(rcode)
					return r, nil
				}
				return nil, err
			}
			off = next
			if rr.typ == typeOPT {
				rcode |= int(rr.ttl>>24) << 4
				r.EDE = append(r.EDE, parseEDE(rr.rdata)...)
				continue
			}
			*sections[si] = append(*sections[si], dnsRR{Name: rr.name, Type: dnsTypeName(int(rr.typ)), TTL: rr.ttl,
				Data: formatRData(msg, rr), RData: append([]byte(nil), rr.rdata...)})
		}
	}
	r.RCode = rcodeName(rcode)
	return r, nil
}

// edeNames are the RFC 8914 Extended DNS Error info codes.
var edeNames = map[int]string{
	0: "Other", 1: "Unsupported DNSKEY Algorithm", 2: "Unsupported DS Digest Type", 3: "Stale Answer",
	4: "Forged Answer", 5: "DNSSEC Indeterminate", 6: "DNSSEC Bogus", 7: "Signature Expired",
	8: "Signature Not Yet Valid", 9: "DNSKEY Missing", 10: "RRSIGs Missing", 11: "No Zone Key Bit Set",
	12: "NSEC Missing", 13: "Cached Error", 14: "Not Ready", 15: "Blocked", 16: "Censored", 17: "Filtered",
	18: "Prohibited", 19: "Stale NXDOMAIN Answer", 20: "Not Authoritative", 21: "Not Supported",
	22: "No Reachable Authority", 23: "Network Error", 24: "Invalid Data",
}

// parseEDE extracts Extended DNS Errors from OPT RDATA.
func parseEDE(opt []byte) []string {
	var out []string
	for p := 0; p+4 <= len(opt); {
		code := binary.BigEndian.Uint16(opt[p:])
		l := int(binary.BigEndian.Uint16(opt[p+2:]))
		if p+4+l > len(opt) {
			break
		}
		v := opt[p+4 : p+4+l]
		p += 4 + l
		if code != ednsEDE || len(v) < 2 {
			continue
		}
		info := int(binary.BigEndian.Uint16(v))
		s := fmt.Sprintf("EDE %d", info)
		if n := edeNames[info]; n != "" {
			s += " (" + n + ")"
		}
		if txt := strings.TrimSpace(strings.TrimRight(string(v[2:]), "\x00")); txt != "" {
			s += ": " + txt
		}
		out = append(out, s)
	}
	return out
}

// typeNXNAME is the RFC 9824 pseudo-type marking a compact denial of existence.
const typeNXNAME = 128

// denies reports whether the reply says name doesn't exist: NXDOMAIN, or an
// RFC 9824 compact denial — NOERROR with an NSEC at name whose type bitmap
// has NXNAME — which Cloudflare's signed zones send instead of NXDOMAIN (so
// resolvers relay NOERROR with no data). Needs the DO bit on the query.
func (r *dnsReply) denies(name string) bool {
	if r.RCode == "NXDOMAIN" {
		return true
	}
	if r.RCode != "NOERROR" {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, rr := range r.Authority {
		if rr.Type == "NSEC" && strings.EqualFold(strings.TrimSuffix(rr.Name, "."), name) && nsecHasType(rr.RData, typeNXNAME) {
			return true
		}
	}
	return false
}

// nsecHasType reports whether an NSEC RDATA's type bitmap (RFC 4034 §4.1.2)
// includes t. The next-domain name is never compressed.
func nsecHasType(rd []byte, t uint16) bool {
	_, off, err := readName(rd, 0)
	if err != nil {
		return false
	}
	win, bit := byte(t>>8), int(t&0xFF)
	for off+2 <= len(rd) {
		w, l := rd[off], int(rd[off+1])
		off += 2
		if off+l > len(rd) {
			return false
		}
		if w == win {
			return bit/8 < l && rd[off+bit/8]&(0x80>>(bit%8)) != 0
		}
		off += l
	}
	return false
}

// queryFunc sends one query and parses the reply. The checks take it as a
// parameter so tests can substitute a fake.
type queryFunc func(ctx context.Context, server, name, qtype string, o queryOpts) (*dnsReply, error)

// wireQuery sends a query over UDP (retrying over TCP when truncated) and
// parses every section of the reply.
func wireQuery(ctx context.Context, server, name, qtype string, o queryOpts) (*dnsReply, error) {
	code, ok := dnsTypeCodes[qtype]
	if !ok {
		return nil, fmt.Errorf("unsupported type %s", qtype)
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	q, id, err := buildQueryOpts(name, uint16(code), o)
	if err != nil {
		return nil, err
	}
	resp, err := exchangeUDP(ctx, server, q)
	if err == nil {
		if r, perr := parseReply(resp, id); perr == nil && r.TC {
			resp, err = exchangeTCP(ctx, server, q)
		}
	}
	if err != nil {
		return nil, errors.New(cleanErr(err))
	}
	return parseReply(resp, id)
}

// ---- DNSSEC record types ----

var dnssecAlgNames = map[uint8]string{
	1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
	10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
}

func algName(a uint8) string {
	if n := dnssecAlgNames[a]; n != "" {
		return n
	}
	return fmt.Sprintf("alg%d", a)
}

var digestNames = map[uint8]string{1: "SHA-1", 2: "SHA-256", 3: "GOST", 4: "SHA-384"}

func digestName(d uint8) string {
	if n := digestNames[d]; n != "" {
		return n
	}
	return fmt.Sprintf("digest%d", d)
}

// dsRecord is a DS RR (RFC 4034 §5).
type dsRecord struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     []byte
}

func parseDS(rd []byte) (dsRecord, error) {
	if len(rd) < 5 {
		return dsRecord{}, errors.New("short DS")
	}
	return dsRecord{KeyTag: binary.BigEndian.Uint16(rd), Algorithm: rd[2], DigestType: rd[3], Digest: append([]byte(nil), rd[4:]...)}, nil
}

func (d dsRecord) String() string {
	return fmt.Sprintf("%d %d %d %s", d.KeyTag, d.Algorithm, d.DigestType, strings.ToUpper(hex.EncodeToString(d.Digest)))
}

// dnskeyRecord is a DNSKEY RR (RFC 4034 §2).
type dnskeyRecord struct {
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	PublicKey []byte
	RData     []byte // wire RDATA, input to the key tag and DS digest
}

func parseDNSKEY(rd []byte) (dnskeyRecord, error) {
	if len(rd) < 5 {
		return dnskeyRecord{}, errors.New("short DNSKEY")
	}
	return dnskeyRecord{Flags: binary.BigEndian.Uint16(rd), Protocol: rd[2], Algorithm: rd[3],
		PublicKey: append([]byte(nil), rd[4:]...), RData: append([]byte(nil), rd...)}, nil
}

// KeyTag is the RFC 4034 Appendix B key tag.
func (k dnskeyRecord) KeyTag() uint16 { return keyTag(k.RData) }

// ZoneKey reports the Zone Key flag (bit 7), required for keys a DS may point to.
func (k dnskeyRecord) ZoneKey() bool { return k.Flags&0x0100 != 0 }

// SEP reports the Secure Entry Point flag (bit 15): by convention the KSK.
func (k dnskeyRecord) SEP() bool { return k.Flags&0x0001 != 0 }

func (k dnskeyRecord) role() string {
	if k.SEP() {
		return "KSK"
	}
	return "ZSK"
}

func (k dnskeyRecord) String() string {
	return fmt.Sprintf("%s %d alg %d (%s), flags %d", k.role(), k.KeyTag(), k.Algorithm, algName(k.Algorithm), k.Flags)
}

// keyTag computes the RFC 4034 Appendix B key tag over DNSKEY RDATA.
func keyTag(rdata []byte) uint16 {
	if len(rdata) >= 4 && rdata[3] == 1 { // RSA/MD5 (Appendix B.1)
		if len(rdata) < 7 {
			return 0
		}
		return binary.BigEndian.Uint16(rdata[len(rdata)-3:])
	}
	var ac uint32
	for i, b := range rdata {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += (ac >> 16) & 0xFFFF
	return uint16(ac & 0xFFFF)
}

// canonicalName is the lower-cased, uncompressed wire form of name (RFC 4034 §6.2).
func canonicalName(name string) []byte {
	b, err := appendName(nil, strings.ToLower(name))
	if err != nil {
		return []byte{0}
	}
	return b
}

// dsDigest computes a DS digest: hash(owner name wire form | DNSKEY RDATA).
// Digest types 1 (SHA-1), 2 (SHA-256) and 4 (SHA-384) are supported.
func dsDigest(owner string, dnskeyRData []byte, digestType uint8) ([]byte, error) {
	data := append(canonicalName(owner), dnskeyRData...)
	switch digestType {
	case 1:
		s := sha1.Sum(data)
		return s[:], nil
	case 2:
		s := sha256.Sum256(data)
		return s[:], nil
	case 4:
		s := sha512.Sum384(data)
		return s[:], nil
	}
	return nil, fmt.Errorf("unsupported DS digest type %d", digestType)
}

// dsFor builds the DS record (digest type 2, SHA-256) a registrar needs for key.
func dsFor(owner string, k dnskeyRecord) dsRecord {
	d, _ := dsDigest(owner, k.RData, 2)
	return dsRecord{KeyTag: k.KeyTag(), Algorithm: k.Algorithm, DigestType: 2, Digest: d}
}

// rrsigRecord is an RRSIG RR (RFC 4034 §3).
type rrsigRecord struct {
	TypeCovered uint16
	Algorithm   uint8
	Labels      uint8
	OrigTTL     uint32
	Expiration  time.Time
	Inception   time.Time
	KeyTag      uint16
	Signer      string
	Signature   []byte
}

func parseRRSIG(rd []byte) (rrsigRecord, error) {
	if len(rd) < 19 {
		return rrsigRecord{}, errors.New("short RRSIG")
	}
	signer, n, err := readName(rd, 18) // signer's name is never compressed (RFC 4034 §3.1.7)
	if err != nil {
		return rrsigRecord{}, err
	}
	return rrsigRecord{
		TypeCovered: binary.BigEndian.Uint16(rd),
		Algorithm:   rd[2],
		Labels:      rd[3],
		OrigTTL:     binary.BigEndian.Uint32(rd[4:]),
		Expiration:  time.Unix(int64(binary.BigEndian.Uint32(rd[8:])), 0).UTC(),
		Inception:   time.Unix(int64(binary.BigEndian.Uint32(rd[12:])), 0).UTC(),
		KeyTag:      binary.BigEndian.Uint16(rd[16:]),
		Signer:      signer,
		Signature:   append([]byte(nil), rd[n:]...),
	}, nil
}

const sigTime = "20060102150405"

// formatDNSSEC renders DS, DNSKEY and RRSIG RDATA; "" if it can't be parsed.
func formatDNSSEC(typ uint16, rd []byte) string {
	switch typ {
	case typeDS:
		if d, err := parseDS(rd); err == nil {
			return d.String()
		}
	case typeDNSKEY:
		if k, err := parseDNSKEY(rd); err == nil {
			return fmt.Sprintf("%d %d %d %s ; %s, key tag %d, %s", k.Flags, k.Protocol, k.Algorithm,
				base64.StdEncoding.EncodeToString(k.PublicKey), k.role(), k.KeyTag(), algName(k.Algorithm))
		}
	case typeRRSIG:
		if s, err := parseRRSIG(rd); err == nil {
			return fmt.Sprintf("%s %d %d %d %s %s %d %s. %s", dnsTypeName(int(s.TypeCovered)), s.Algorithm, s.Labels, s.OrigTTL,
				s.Expiration.Format(sigTime), s.Inception.Format(sigTime), s.KeyTag, s.Signer, base64.StdEncoding.EncodeToString(s.Signature))
		}
	}
	return ""
}
