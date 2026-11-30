package probe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"strings"
	"time"
)

func certInfo(c *x509.Certificate, host string, withPEM bool) CertInfo {
	sum := sha256.Sum256(c.Raw)
	ci := CertInfo{
		Subject:     c.Subject.String(),
		CommonName:  c.Subject.CommonName,
		Issuer:      c.Issuer.String(),
		IssuerCN:    c.Issuer.CommonName,
		NotBefore:   c.NotBefore,
		NotAfter:    c.NotAfter,
		DaysLeft:    int(math.Floor(time.Until(c.NotAfter).Hours() / 24)),
		Serial:      strings.ToUpper(hex.EncodeToString(c.SerialNumber.Bytes())),
		SigAlg:      c.SignatureAlgorithm.String(),
		KeyType:     keyType(c),
		SHA256:      strings.ToUpper(hex.EncodeToString(sum[:])),
		IsCA:        c.IsCA,
		SelfSigned:  bytes.Equal(c.RawIssuer, c.RawSubject),
		OCSPServers: c.OCSPServer,
		IssuerURLs:  c.IssuingCertificateURL,
	}
	if len(c.Issuer.Organization) > 0 {
		ci.IssuerOrg = c.Issuer.Organization[0]
	}
	sans := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		sans = append(sans, ip.String())
	}
	ci.SANCount = len(sans)
	if len(sans) > 100 {
		sans = sans[:100]
	}
	ci.SANs = sans
	if contains(c.Issuer.CommonName, "CloudFlare Origin") || contains(strings.Join(c.Issuer.OrganizationalUnit, " "), "CloudFlare Origin") {
		ci.OriginCA = true
	}
	if host != "" && !c.IsCA {
		ok := c.VerifyHostname(host) == nil
		ci.MatchesHost = &ok
	}
	if withPEM {
		ci.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return ci
}

func keyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

// tlsVersionName returns e.g. "TLS 1.3".
func tlsVersionName(v uint16) string {
	if v == 0 {
		return ""
	}
	return tls.VersionName(v)
}

// verifyChain verifies peer certs against system roots for host, returning
// "" when valid.
func verifyChain(certs []*x509.Certificate, host string) string {
	if len(certs) == 0 {
		return "no certificates presented"
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if err != nil {
		return err.Error()
	}
	return ""
}

func summariseTLS(st *tls.ConnectionState, host string, insecure bool, withPEM bool) *TLSSummary {
	if st == nil {
		return nil
	}
	s := &TLSSummary{
		Version:     tlsVersionName(st.Version),
		Cipher:      tls.CipherSuiteName(st.CipherSuite),
		ALPN:        st.NegotiatedProtocol,
		ServerName:  st.ServerName,
		Resumed:     st.DidResume,
		OCSPStapled: len(st.OCSPResponse) > 0,
		SCTCount:    len(st.SignedCertificateTimestamps),
	}
	if st.CurveID != 0 {
		s.KeyExchange = st.CurveID.String()
	}
	if insecure {
		s.VerifyError = verifyChain(st.PeerCertificates, host)
		s.Verified = s.VerifyError == ""
	} else {
		s.Verified = len(st.VerifiedChains) > 0
	}
	for _, c := range st.PeerCertificates {
		s.Chain = append(s.Chain, certInfo(c, host, withPEM))
	}
	return s
}
