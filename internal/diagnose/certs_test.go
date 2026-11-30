package diagnose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

// testCA is a throwaway certificate authority for building origin chains.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64 = 100

func nextSerial() *big.Int { serial++; return big.NewInt(serial) }

func newCA(t *testing.T, subject pkix.Name) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: subject,
		NotBefore: time.Now().Add(-400 * 24 * time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// leaf issues a server certificate for names, valid from nb to na. A nil ca
// makes it self-signed.
func leaf(t *testing.T, ca *testCA, names []string, nb, na time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// intermediate issues a sub-CA under ca, as public CAs do.
func (ca *testCA) intermediate(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: "Rayscope Test Issuing CA"},
		NotBefore: ca.cert.NotBefore, NotAfter: ca.cert.NotAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key}
}

// chained issues a leaf from an intermediate of ca and sends both.
func chained(t *testing.T, ca *testCA, names []string, nb, na time.Time) tls.Certificate {
	t.Helper()
	inter := ca.intermediate(t)
	c := leaf(t, inter, names, nb, na)
	c.Certificate = append(c.Certificate, inter.cert.Raw)
	return c
}

func certInfos(t *testing.T, c tls.Certificate) []probe.CertInfo {
	t.Helper()
	var out []probe.CertInfo
	for _, der := range c.Certificate {
		out = append(out, probe.CertInfo{PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	}
	return out
}

func TestEmbeddedOriginCARoots(t *testing.T) {
	want := map[string]string{
		"CloudFlare Origin SSL Certificate Authority":     "D3C7E85C91707FC0A12ABC5D88266747AA4FA8E7B162F633FFB3C9D989947620",
		"CloudFlare Origin SSL ECC Certificate Authority": "AA63697A22764B67B2134CE14CB5690EA336940B93986113F49545917832D80D",
	}
	roots := OriginCARoots()
	if len(roots) != 2 {
		t.Fatalf("want 2 Origin CA roots, got %d", len(roots))
	}
	for _, c := range roots {
		ou := strings.Join(c.Subject.OrganizationalUnit, "")
		sum := sha256.Sum256(c.Raw)
		got := strings.ToUpper(hex.EncodeToString(sum[:]))
		if want[ou] != got {
			t.Errorf("%s: fingerprint %s, want %s", ou, got, want[ou])
		}
		if !c.IsCA || !isOriginCAName(c) {
			t.Errorf("%s: not recognised as the Origin CA", ou)
		}
	}
}

func TestCheckCert(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	ca := newCA(t, pkix.Name{CommonName: "Rayscope Test Root", Organization: []string{"Test CA Ltd"}})
	oca := newCA(t, pkix.Name{Organization: []string{"CloudFlare, Inc."}, OrganizationalUnit: []string{"CloudFlare Origin SSL Certificate Authority"}})
	other := newCA(t, pkix.Name{CommonName: "Unknown Root"})
	host := "origin.test"
	tests := []struct {
		name          string
		cert          tls.Certificate
		valid         bool
		problem       string
		expired       bool
		selfSigned    bool
		originCA      bool
		publicTrusted bool
		missingInter  bool
	}{
		{"valid, full chain sent", chained(t, ca, []string{host}, now.Add(-day), now.Add(90*day)), true, "", false, false, false, true, false},
		{"valid, leaf only", leaf(t, ca, []string{host}, now.Add(-day), now.Add(90*day)), true, "", false, false, false, true, true},
		{"wildcard covers host", leaf(t, ca, []string{"*.test"}, now.Add(-day), now.Add(90*day)), true, "", false, false, false, true, true},
		{"expired", leaf(t, ca, []string{host}, now.Add(-90*day), now.Add(-2*day)), false, "expired", true, false, false, true, true},
		{"not yet valid", leaf(t, ca, []string{host}, now.Add(2*day), now.Add(90*day)), false, "not valid until", false, false, false, true, true},
		{"wrong host", leaf(t, ca, []string{"other.test"}, now.Add(-day), now.Add(90*day)), false, "doesn't cover origin.test", false, false, false, true, true},
		{"self-signed", leaf(t, nil, []string{host}, now.Add(-day), now.Add(90*day)), false, "self-signed", false, true, false, false, false},
		{"untrusted CA", leaf(t, other, []string{host}, now.Add(-day), now.Add(90*day)), false, "not issued by a publicly trusted CA", false, false, false, false, true},
		{"Cloudflare Origin CA", leaf(t, oca, []string{host}, now.Add(-day), now.Add(15*365*day)), true, "", false, false, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cc, err := checkCert(certInfos(t, tt.cert), host, certEnv{roots: ca.pool(), originCA: oca.pool(), now: now})
			if err != nil {
				t.Fatal(err)
			}
			if cc.ValidForStrict != tt.valid {
				t.Errorf("ValidForStrict = %v, want %v (problems %v)", cc.ValidForStrict, tt.valid, cc.Problems)
			}
			if tt.problem != "" && !strings.Contains(strings.Join(cc.Problems, "|"), tt.problem) {
				t.Errorf("problems %v, want one containing %q", cc.Problems, tt.problem)
			}
			if cc.Expired != tt.expired || cc.SelfSigned != tt.selfSigned || cc.OriginCA != tt.originCA || cc.PublicTrusted != tt.publicTrusted {
				t.Errorf("expired=%v selfSigned=%v originCA=%v public=%v, want %v %v %v %v",
					cc.Expired, cc.SelfSigned, cc.OriginCA, cc.PublicTrusted, tt.expired, tt.selfSigned, tt.originCA, tt.publicTrusted)
			}
			if cc.MissingIntermediates != tt.missingInter {
				t.Errorf("MissingIntermediates = %v, want %v", cc.MissingIntermediates, tt.missingInter)
			}
		})
	}
}

func TestCheckCertNoCertificate(t *testing.T) {
	if _, err := checkCert(nil, "x.test", certEnv{}); err == nil {
		t.Fatal("want an error for an empty chain")
	}
}

func TestIsReserved(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "192.168.0.10": true, "172.16.5.4": true, "100.64.1.1": true, "169.254.1.1": true,
		"203.0.113.10": true, "fd00::1": true, "0.0.0.0": true,
		"127.0.0.1": false, "::1": false, "1.1.1.1": false, "93.184.215.14": false, "2606:4700::1111": false, "not-an-ip": false,
	} {
		if got := isReserved(ip); got != want {
			t.Errorf("isReserved(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestDialState(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{&net.OpError{Op: "dial", Net: "tcp", Err: errString("connectex: No connection could be made because the target machine actively refused it.")}, "refused"},
		{&net.OpError{Op: "dial", Net: "tcp", Err: errString("connect: connection refused")}, "refused"},
		{timeoutErr{}, "timeout"},
		{errString("dial tcp 203.0.113.1:443: i/o timeout"), "timeout"},
		{errString("connectex: A socket operation was attempted to an unreachable host."), "unreachable"},
		{errString("connect: no route to host"), "unreachable"},
		{errString("read: connection reset by peer"), "reset"},
		{errString("something odd"), "error"},
	}
	for _, tt := range tests {
		if got := dialState(tt.err); got != tt.want {
			t.Errorf("dialState(%v) = %s, want %s", tt.err, got, tt.want)
		}
	}
}

type errString string

func (e errString) Error() string { return string(e) }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "dial tcp: i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
