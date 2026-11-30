package diagnose

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
)

//go:embed origin_ca_roots.pem
var originCARootsPEM []byte

var (
	originCAOnce  sync.Once
	originCAPool  *x509.CertPool
	originCACerts []*x509.Certificate
)

// OriginCARoots returns Cloudflare's Origin CA root certificates (RSA and
// ECC), embedded from origin_ca_roots.pem.
func OriginCARoots() []*x509.Certificate {
	loadOriginCA()
	return originCACerts
}

func originCARootPool() *x509.CertPool {
	loadOriginCA()
	return originCAPool
}

func loadOriginCA() {
	originCAOnce.Do(func() {
		originCAPool = x509.NewCertPool()
		for _, c := range parsePEMCerts(string(originCARootsPEM)) {
			originCACerts = append(originCACerts, c)
			originCAPool.AddCert(c)
		}
	})
}

// parsePEMCerts decodes every CERTIFICATE block in s, skipping anything else.
func parsePEMCerts(s string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// CertCheck is the origin certificate judged the way Cloudflare judges it
// under Full (strict): unexpired, issued by a publicly trusted CA or the
// Cloudflare Origin CA, and covering the hostname.
type CertCheck struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	SANs        []string  `json:"sans,omitempty"`
	SANCount    int       `json:"sanCount"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	DaysLeft    int       `json:"daysLeft"`
	KeyType     string    `json:"keyType,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	ChainLength int       `json:"chainLength"` // certificates the origin sent

	Expired     bool `json:"expired"`
	NotYetValid bool `json:"notYetValid"`
	MatchesHost bool `json:"matchesHost"`
	SelfSigned  bool `json:"selfSigned"`
	// PublicTrusted: the chain verifies against the system roots (validity
	// dates aside — expiry is reported separately).
	PublicTrusted bool   `json:"publicTrusted"`
	TrustError    string `json:"trustError,omitempty"`
	// OriginCA: the chain verifies against the embedded Cloudflare Origin CA
	// roots. OriginCAIssuer: the issuer name says Origin CA (even if the chain
	// did not verify).
	OriginCA       bool `json:"originCa"`
	OriginCAIssuer bool `json:"originCaIssuer,omitempty"`
	// MissingIntermediates: a publicly issued leaf was sent without its
	// intermediates. Public CAs never sign leaves straight from a root, so the
	// edge may be unable to build the chain (a 526 cause).
	MissingIntermediates bool `json:"missingIntermediates,omitempty"`

	// ValidForStrict: what Full (strict) requires. Problems lists every reason
	// it isn't.
	ValidForStrict bool     `json:"validForStrict"`
	Problems       []string `json:"problems,omitempty"`
}

// certEnv carries the trust stores, so tests can stand in their own CA.
type certEnv struct {
	roots    *x509.CertPool // nil = system roots
	originCA *x509.CertPool // nil = embedded Cloudflare Origin CA roots
	now      time.Time
}

// checkCert evaluates the chain an origin presented for host (leaf first,
// with PEMs, as probe.InspectTLS returns it).
func checkCert(sent []probe.CertInfo, host string, env certEnv) (*CertCheck, error) {
	var chain []*x509.Certificate
	for _, ci := range sent {
		chain = append(chain, parsePEMCerts(ci.PEM)...)
	}
	if len(chain) == 0 {
		return nil, errors.New("no certificate presented")
	}
	if env.now.IsZero() {
		env.now = time.Now()
	}
	if env.originCA == nil {
		env.originCA = originCARootPool()
	}
	leaf := chain[0]
	cc := &CertCheck{
		Subject:     firstNonEmpty(leaf.Subject.CommonName, leaf.Subject.String()),
		Issuer:      issuerName(leaf),
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
		DaysLeft:    int(math.Floor(leaf.NotAfter.Sub(env.now).Hours() / 24)),
		ChainLength: len(chain),
		Expired:     env.now.After(leaf.NotAfter),
		NotYetValid: env.now.Before(leaf.NotBefore),
		SelfSigned:  bytes.Equal(leaf.RawIssuer, leaf.RawSubject),
	}
	if len(sent) > 0 {
		cc.KeyType, cc.SHA256 = sent[0].KeyType, sent[0].SHA256
	}
	cc.SANs = append(cc.SANs, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		cc.SANs = append(cc.SANs, ip.String())
	}
	cc.SANCount = len(cc.SANs)
	if len(cc.SANs) > 20 {
		cc.SANs = cc.SANs[:20]
	}
	cc.MatchesHost = host != "" && leaf.VerifyHostname(host) == nil
	cc.OriginCAIssuer = isOriginCAName(leaf)

	// Verify trust at a moment inside the leaf's validity, so an expired
	// certificate is reported as expired rather than as untrusted.
	at := env.now
	if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Minute)
	}
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Minute)
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	verify := func(roots *x509.CertPool) error {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	if err := verify(env.originCA); err == nil {
		cc.OriginCA = true
	}
	if !cc.OriginCA {
		if err := verify(env.roots); err == nil {
			cc.PublicTrusted = true
		} else {
			cc.TrustError = shortErr(err.Error())
		}
	}
	cc.MissingIntermediates = cc.ChainLength == 1 && !cc.SelfSigned && !cc.OriginCA && !cc.OriginCAIssuer

	if cc.Expired {
		cc.Problems = append(cc.Problems, fmt.Sprintf("expired %s (%d days ago)", leaf.NotAfter.UTC().Format("2006-01-02"), -cc.DaysLeft))
	}
	if cc.NotYetValid {
		cc.Problems = append(cc.Problems, "not valid until "+leaf.NotBefore.UTC().Format("2006-01-02 15:04 MST"))
	}
	if !cc.MatchesHost {
		cc.Problems = append(cc.Problems, fmt.Sprintf("doesn't cover %s (CN %q, SANs %s)", host, leaf.Subject.CommonName, sanList(cc.SANs, cc.SANCount)))
	}
	switch {
	case cc.OriginCA || cc.PublicTrusted:
	case cc.SelfSigned:
		cc.Problems = append(cc.Problems, "self-signed — not issued by a publicly trusted CA or the Cloudflare Origin CA")
	case cc.OriginCAIssuer:
		cc.Problems = append(cc.Problems, "names the Cloudflare Origin CA as issuer but doesn't verify against its roots")
	default:
		cc.Problems = append(cc.Problems, "not issued by a publicly trusted CA or the Cloudflare Origin CA ("+cc.TrustError+")")
	}
	cc.ValidForStrict = len(cc.Problems) == 0
	return cc, nil
}

func issuerName(c *x509.Certificate) string {
	org, cn := "", c.Issuer.CommonName
	if len(c.Issuer.Organization) > 0 {
		org = c.Issuer.Organization[0]
	}
	if cn == "" && len(c.Issuer.OrganizationalUnit) > 0 {
		cn = c.Issuer.OrganizationalUnit[0] // Origin CA roots have no CN
	}
	if org != "" && cn != "" {
		return org + " — " + cn
	}
	return firstNonEmpty(cn, org, c.Issuer.String())
}

func isOriginCAName(c *x509.Certificate) bool {
	names := c.Issuer.CommonName + " " + strings.Join(c.Issuer.OrganizationalUnit, " ")
	return strings.Contains(strings.ToLower(names), "cloudflare origin")
}

func sanList(sans []string, total int) string {
	if total == 0 {
		return "none"
	}
	show := sans
	if len(show) > 5 {
		show = show[:5]
	}
	s := strings.Join(show, ", ")
	if total > len(show) {
		s += fmt.Sprintf(" +%d more", total-len(show))
	}
	return s
}

func shortErr(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 160 {
		s = string(r[:160]) + "…"
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
