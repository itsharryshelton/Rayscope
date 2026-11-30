package probe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sync"
	"syscall"
)

// quicCapture wraps the UDP socket a QUIC client dials from and decrypts its
// first Initial packets (whose keys derive from the public destination
// connection ID, RFC 9001 §5.2) to recover the ClientHello it sent, so JA4
// can be computed for HTTP/3 too. It embeds only net.PacketConn, so quic-go
// uses its basic read/write path and every datagram passes through WriteTo.
type quicCapture struct {
	net.PacketConn
	udp *net.UDPConn

	mu     sync.Mutex
	crypto map[uint64][]byte // CRYPTO frame data by offset
	dcid   []byte
	msg    []byte
	done   bool
	got    bool // any datagram received
}

func newQUICCapture(udp *net.UDPConn) *quicCapture {
	return &quicCapture{PacketConn: udp, udp: udp, crypto: map[uint64][]byte{}}
}

func (q *quicCapture) SetReadBuffer(n int) error             { return q.udp.SetReadBuffer(n) }
func (q *quicCapture) SetWriteBuffer(n int) error            { return q.udp.SetWriteBuffer(n) }
func (q *quicCapture) SyscallConn() (syscall.RawConn, error) { return q.udp.SyscallConn() }
func (q *quicCapture) received() bool                        { q.mu.Lock(); defer q.mu.Unlock(); return q.got }
func (q *quicCapture) hello() []byte                         { q.mu.Lock(); defer q.mu.Unlock(); return q.msg }
func (q *quicCapture) WriteTo(p []byte, a net.Addr) (int, error) {
	q.observe(p)
	return q.PacketConn.WriteTo(p, a)
}
func (q *quicCapture) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := q.PacketConn.ReadFrom(p)
	if err == nil {
		q.mu.Lock()
		q.got = true
		q.mu.Unlock()
	}
	return n, a, err
}

func (q *quicCapture) observe(p []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.done {
		return
	}
	for len(p) > 0 && !q.done {
		rest, frames, dcid, ok := openClientInitial(p, q.dcid)
		if !ok {
			return
		}
		if q.dcid == nil {
			q.dcid = dcid
		}
		q.addCrypto(frames)
		p = rest
	}
}

// addCrypto collects CRYPTO frames and checks whether the ClientHello is
// complete.
func (q *quicCapture) addCrypto(frames []byte) {
	r := reader(frames)
	for len(r) > 0 {
		typ := r[0]
		switch {
		case typ == 0x00 || typ == 0x01: // PADDING, PING
			r = r[1:]
		case typ == 0x06: // CRYPTO
			r = r[1:]
			off, ok1 := r.varint()
			n, ok2 := r.varint()
			if !ok1 || !ok2 || uint64(len(r)) < n {
				return
			}
			q.crypto[off] = append([]byte(nil), r[:n]...)
			r = r[n:]
		default:
			return // ACK etc: nothing more of interest in a client's first flight
		}
	}
	var stream []byte
	for {
		d, ok := q.crypto[uint64(len(stream))]
		if !ok || len(d) == 0 {
			break
		}
		stream = append(stream, d...)
	}
	if len(stream) >= 4 {
		want := 4 + (int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3]))
		if len(stream) >= want {
			q.msg, q.done, q.crypto = stream[:want], true, nil
		}
	}
	if len(q.crypto) > 64 {
		q.done, q.crypto = true, nil
	}
}

func (r *reader) varint() (uint64, bool) {
	if len(*r) == 0 {
		return 0, false
	}
	l := 1 << ((*r)[0] >> 6)
	if len(*r) < l {
		return 0, false
	}
	v := uint64((*r)[0] & 0x3f)
	for i := 1; i < l; i++ {
		v = v<<8 | uint64((*r)[i])
	}
	*r = (*r)[l:]
	return v, true
}

var quicV1InitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func hkdfExpandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(full))}
	info = append(info, full...)
	info = append(info, 0)
	out, _ := hkdf.Expand(sha256.New, secret, string(info), n)
	return out
}

// quicClientInitialKeys derives the client Initial key, IV and header
// protection key for QUIC v1.
func quicClientInitialKeys(dcid []byte) (key, iv, hp []byte) {
	initial, _ := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	client := hkdfExpandLabel(initial, "client in", 32)
	return hkdfExpandLabel(client, "quic key", 16), hkdfExpandLabel(client, "quic iv", 12), hkdfExpandLabel(client, "quic hp", 16)
}

// openClientInitial decrypts one QUIC v1 Initial packet at the start of p
// and returns the remaining (coalesced) bytes and the plaintext frames. keyDCID
// pins the connection ID the keys derive from (the client's first DCID).
func openClientInitial(p, keyDCID []byte) (rest, frames, dcid []byte, ok bool) {
	if len(p) < 7 || p[0]&0x80 == 0 || (p[0]>>4)&0x3 != 0 { // long header, type Initial
		return nil, nil, nil, false
	}
	if binary.BigEndian.Uint32(p[1:5]) != 1 {
		return nil, nil, nil, false // only QUIC v1
	}
	r := reader(p[5:])
	d, ok1 := r.vec8()
	_, ok2 := r.vec8() // SCID
	if !ok1 || !ok2 {
		return nil, nil, nil, false
	}
	tokLen, ok3 := r.varint()
	if !ok3 || uint64(len(r)) < tokLen {
		return nil, nil, nil, false
	}
	r = r[tokLen:]
	length, ok4 := r.varint()
	if !ok4 || uint64(len(r)) < length || length < 20 {
		return nil, nil, nil, false
	}
	pnOff := len(p) - len(r)
	end := pnOff + int(length)
	if keyDCID == nil {
		keyDCID = d
	}
	key, iv, hpKey := quicClientInitialKeys(keyDCID)
	hpc, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, nil, nil, false
	}
	pkt := append([]byte(nil), p[:end]...)
	mask := make([]byte, 16)
	hpc.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(pkt[pnOff+i])
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, false
	}
	nonce := append([]byte(nil), iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	hdr := pkt[:pnOff+pnLen]
	plain, err := aead.Open(nil, nonce, pkt[pnOff+pnLen:], hdr)
	if err != nil {
		return nil, nil, nil, false
	}
	return p[end:], plain, append([]byte(nil), d...), true
}
