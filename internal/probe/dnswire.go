package probe

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Minimal DNS wire-format client (RFC 1035 + EDNS0), used to query a specific
// resolver or authoritative nameserver directly over UDP with TCP fallback.

func buildQuery(name string, qtype uint16) ([]byte, uint16, error) {
	return buildQueryOpts(name, qtype, queryOpts{RD: true})
}

type wireRR struct {
	name  string
	typ   uint16
	ttl   uint32
	rdata []byte
	off   int // offset of rdata within msg (for name decompression)
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	next := 0
	for hops := 0; hops < 64; hops++ {
		if off >= len(msg) {
			return "", 0, errors.New("name out of range")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				next = off + 1
			}
			return strings.Join(labels, "."), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errors.New("bad pointer")
			}
			if !jumped {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			jumped = true
		default:
			if off+1+l > len(msg) {
				return "", 0, errors.New("label out of range")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errors.New("name loop")
}

func parseResponse(msg []byte, id uint16) (rcode int, truncated bool, answers []wireRR, err error) {
	if len(msg) < 12 {
		return 0, false, nil, errors.New("short response")
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return 0, false, nil, errors.New("id mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	truncated = flags&0x0200 != 0
	rcode = int(flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(msg, off)
		if err != nil {
			return rcode, truncated, nil, err
		}
		off = n + 4
	}
	for i := 0; i < an; i++ {
		rr, next, err := readRR(msg, off)
		if err != nil {
			return rcode, truncated, answers, err
		}
		answers = append(answers, rr)
		off = next
	}
	return rcode, truncated, answers, nil
}

func formatRData(msg []byte, rr wireRR) string {
	d := rr.rdata
	nameAt := func(o int) string {
		n, _, err := readName(msg, rr.off+o)
		if err != nil {
			return "?"
		}
		return n
	}
	switch rr.typ {
	case 1, 28:
		if a, ok := netip.AddrFromSlice(d); ok {
			return a.Unmap().String()
		}
	case 2, 5, 12:
		return nameAt(0)
	case 15:
		if len(d) >= 3 {
			return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d), nameAt(2))
		}
	case 16:
		var parts []string
		for i := 0; i < len(d); {
			l := int(d[i])
			if i+1+l > len(d) {
				break
			}
			parts = append(parts, string(d[i+1:i+1+l]))
			i += 1 + l
		}
		return strings.Join(parts, "")
	case 6:
		mname, n1, err := readName(msg, rr.off)
		if err != nil {
			break
		}
		rname, n2, err := readName(msg, n1)
		if err != nil || n2+20 > len(msg) {
			break
		}
		v := msg[n2:]
		return fmt.Sprintf("%s %s %d %d %d %d %d", mname, rname, binary.BigEndian.Uint32(v), binary.BigEndian.Uint32(v[4:]),
			binary.BigEndian.Uint32(v[8:]), binary.BigEndian.Uint32(v[12:]), binary.BigEndian.Uint32(v[16:]))
	case 33:
		if len(d) >= 7 {
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint16(d[4:]), nameAt(6))
		}
	case 257:
		if len(d) >= 2 && int(d[1])+2 <= len(d) {
			return fmt.Sprintf("%d %s %q", d[0], d[2:2+d[1]], d[2+d[1]:])
		}
	case 64, 65:
		return formatSVCB(msg, rr)
	case typeDS, typeDNSKEY, typeRRSIG:
		if s := formatDNSSEC(rr.typ, d); s != "" {
			return s
		}
	}
	return hex.EncodeToString(d)
}

func formatSVCB(msg []byte, rr wireRR) string {
	d := rr.rdata
	if len(d) < 3 {
		return hex.EncodeToString(d)
	}
	prio := binary.BigEndian.Uint16(d)
	target, n, err := readName(msg, rr.off+2)
	if err != nil {
		return hex.EncodeToString(d)
	}
	if target == "" {
		target = "."
	}
	out := []string{strconv.Itoa(int(prio)), target}
	p := n - rr.off
	for p+4 <= len(d) {
		key := binary.BigEndian.Uint16(d[p:])
		l := int(binary.BigEndian.Uint16(d[p+2:]))
		if p+4+l > len(d) {
			break
		}
		v := d[p+4 : p+4+l]
		p += 4 + l
		switch key {
		case 1: // alpn
			var ids []string
			for i := 0; i < len(v); {
				ll := int(v[i])
				if i+1+ll > len(v) {
					break
				}
				ids = append(ids, string(v[i+1:i+1+ll]))
				i += 1 + ll
			}
			out = append(out, "alpn="+strings.Join(ids, ","))
		case 2:
			out = append(out, "no-default-alpn")
		case 3:
			if len(v) == 2 {
				out = append(out, fmt.Sprintf("port=%d", binary.BigEndian.Uint16(v)))
			}
		case 4, 6:
			var ips []string
			step := 4
			if key == 6 {
				step = 16
			}
			for i := 0; i+step <= len(v); i += step {
				if a, ok := netip.AddrFromSlice(v[i : i+step]); ok {
					ips = append(ips, a.String())
				}
			}
			name := "ipv4hint="
			if key == 6 {
				name = "ipv6hint="
			}
			out = append(out, name+strings.Join(ips, ","))
		case 5:
			out = append(out, "ech="+base64.StdEncoding.EncodeToString(v))
		default:
			out = append(out, fmt.Sprintf("key%d=%x", key, v))
		}
	}
	return strings.Join(out, " ")
}

// wireLookup queries server (ip or ip:port) for name/type.
func wireLookup(ctx context.Context, server, name, typ string) DNSAnswer {
	var a DNSAnswer
	code, ok := dnsTypeCodes[typ]
	if !ok {
		a.Status, a.Error = "ERROR", "unsupported type "+typ
		return a
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	q, id, err := buildQuery(name, uint16(code))
	if err != nil {
		a.Status, a.Error = "ERROR", err.Error()
		return a
	}
	resp, err := exchangeUDP(ctx, server, q)
	if err == nil {
		if rc, tc, _, perr := parseResponse(resp, id); perr == nil && tc {
			_ = rc
			resp, err = exchangeTCP(ctx, server, q)
		}
	}
	if err != nil {
		a.Status, a.Error = "ERROR", err.Error()
		return a
	}
	rcode, _, rrs, err := parseResponse(resp, id)
	if err != nil {
		a.Status, a.Error = "ERROR", err.Error()
		return a
	}
	a.Status = dnsRcodes[rcode]
	if a.Status == "" {
		a.Status = fmt.Sprintf("RCODE%d", rcode)
	}
	for _, rr := range rrs {
		a.Records = append(a.Records, DNSRecord{Name: rr.name, Type: dnsTypeName(int(rr.typ)), TTL: int(rr.ttl), Data: formatRData(resp, rr)})
	}
	return a
}

func exchangeUDP(ctx context.Context, server string, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func exchangeTCP(ctx context.Context, server string, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := c.Write(append(msg, q...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
