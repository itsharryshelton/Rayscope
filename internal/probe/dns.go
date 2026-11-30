package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// DNSSpec describes a DNS lookup across one or more resolvers.
type DNSSpec struct {
	Name      string   `json:"name" jsonschema:"hostname to resolve (URL accepted)"`
	Types     []string `json:"types,omitempty" jsonschema:"record types e.g. A AAAA CNAME NS MX TXT CAA HTTPS SOA; default A AAAA CNAME NS HTTPS"`
	Resolvers []string `json:"resolvers,omitempty" jsonschema:"system, cloudflare (1.1.1.1), google (8.8.8.8), quad9, cloudflare-doh, google-doh, authoritative (zone's own NS), or any resolver IP/hostname; default system and cloudflare"`
	TimeoutMs int      `json:"timeoutMs,omitempty"`
	Checks    bool     `json:"checks,omitempty" jsonschema:"also run Cloudflare support checks: delegation (registrar NS vs the zone's NS vs the Cloudflare-assigned pair) and lame nameservers, DNSSEC chain (DS at the registrar vs DNSKEY, 1.1.1.1 validation), CAA vs Cloudflare's CAs (incl. the Universal SSL wildcard), and partial (CNAME) setup. Adds queries to the parent and authoritative servers"`
	// ExpectedNS is the Cloudflare-assigned nameserver pair, compared with the
	// registrar's delegation when Checks is set.
	ExpectedNS []string `json:"expectedNameservers,omitempty" jsonschema:"Cloudflare-assigned nameservers for the zone, compared with the registrar delegation when checks is set; filled from the active customer's pulled zone when omitted"`
}

// DNSRecord is one answer record.
type DNSRecord struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	TTL        int    `json:"ttl"`
	Data       string `json:"data"`
	Cloudflare bool   `json:"cloudflare,omitempty"`
}

// DNSAnswer is the answer set from one resolver for one type.
type DNSAnswer struct {
	Resolver string      `json:"resolver"`
	Type     string      `json:"type"`
	Status   string      `json:"status"`
	Records  []DNSRecord `json:"records,omitempty"`
	Error    string      `json:"error,omitempty"`
	Ms       float64     `json:"ms"`
}

// DNSSummary condenses the answers.
type DNSSummary struct {
	IPs               []string `json:"ips,omitempty"`
	CloudflareIPs     bool     `json:"cloudflareIps"`
	CNAMEChain        []string `json:"cnameChain,omitempty"`
	Nameservers       []string `json:"nameservers,omitempty"`
	NSProvider        string   `json:"nsProvider,omitempty"`
	CNAMEProvider     string   `json:"cnameProvider,omitempty"`
	ECH               bool     `json:"ech"`
	HTTPSRecordALPN   string   `json:"httpsRecordAlpn,omitempty"`
	ResolversDisagree bool     `json:"resolversDisagree"`
}

// DNSResult is the full outcome of a DNS lookup.
type DNSResult struct {
	Spec      DNSSpec     `json:"spec"`
	StartedAt time.Time   `json:"startedAt"`
	Name      string      `json:"name"`
	Answers   []DNSAnswer `json:"answers"`
	Summary   DNSSummary  `json:"summary"`
	Flags     []Flag      `json:"flags,omitempty"`
	Error     string      `json:"error,omitempty"`
	Zone      string      `json:"zone,omitempty"`   // zone apex found by the checks
	Checks    []DNSCheck  `json:"checks,omitempty"` // Cloudflare support checks (spec.Checks)
}

var dnsTypeCodes = map[string]int{
	"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
	"SRV": 33, "DS": 43, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48, "NSEC3": 50, "SVCB": 64, "HTTPS": 65, "CAA": 257,
}

func dnsTypeName(code int) string {
	for k, v := range dnsTypeCodes {
		if v == code {
			return k
		}
	}
	return fmt.Sprintf("TYPE%d", code)
}

var dnsRcodes = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

var dohEndpoints = map[string]string{
	"cloudflare-doh": "https://cloudflare-dns.com/dns-query",
	"google-doh":     "https://dns.google/resolve",
}

var udpResolvers = map[string]string{
	"cloudflare": "1.1.1.1",
	"google":     "8.8.8.8",
	"quad9":      "9.9.9.9",
}

// findAuthoritative returns the first nameserver host for name or its parents.
func findAuthoritative(ctx context.Context, name string) (string, error) {
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-1; i++ {
		zone := strings.Join(labels[i:], ".")
		ns, err := net.DefaultResolver.LookupNS(ctx, zone)
		if err == nil && len(ns) > 0 {
			return strings.TrimSuffix(ns[0].Host, "."), nil
		}
	}
	return "", fmt.Errorf("no NS found for %s", name)
}

// resolveServer turns a resolver key, IP or hostname into an address for wireLookup.
func resolveServer(ctx context.Context, r string) (string, error) {
	if ip, ok := udpResolvers[r]; ok {
		return ip, nil
	}
	if _, _, err := net.SplitHostPort(r); err == nil {
		return r, nil
	}
	if net.ParseIP(strings.Trim(r, "[]")) != nil {
		return r, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, r)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("cannot resolve nameserver %s", r)
	}
	var s []string
	for _, ip := range ips {
		s = append(s, ip.IP.String())
	}
	return pickIP(s), nil
}

func normaliseName(n string) string {
	n = strings.TrimSpace(n)
	if strings.Contains(n, "://") {
		if u, err := url.Parse(n); err == nil {
			n = u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(n); err == nil {
		n = h
	}
	return strings.TrimSuffix(strings.ToLower(n), ".")
}

// LookupDNS queries each resolver for each type in parallel.
func LookupDNS(ctx context.Context, spec DNSSpec) *DNSResult {
	spec.Name = normaliseName(spec.Name)
	if len(spec.Types) == 0 {
		spec.Types = []string{"A", "AAAA", "CNAME", "NS", "HTTPS"}
	}
	if len(spec.Resolvers) == 0 {
		spec.Resolvers = []string{"system", "cloudflare"}
	}
	if spec.TimeoutMs <= 0 {
		spec.TimeoutMs = 8000
	}
	res := &DNSResult{Spec: spec, StartedAt: time.Now(), Name: spec.Name}
	if spec.Name == "" {
		res.Error = "name is required"
		return res
	}
	checksDone := startDNSChecks(ctx, spec, res) // runs alongside the lookups
	ctx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutMs)*time.Millisecond)
	defer cancel()

	type job struct{ resolver, typ string }
	var jobs []job
	for _, r := range spec.Resolvers {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "authoritative" || r == "auth" {
			if ns, err := findAuthoritative(ctx, spec.Name); err == nil {
				r = ns
			}
		}
		for _, t := range spec.Types {
			jobs = append(jobs, job{r, strings.ToUpper(t)})
		}
	}
	res.Answers = make([]DNSAnswer, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			var a DNSAnswer
			if j.resolver == "system" {
				a = systemLookup(ctx, spec.Name, j.typ)
			} else if ep, ok := dohEndpoints[j.resolver]; ok {
				a = dohLookup(ctx, ep, spec.Name, j.typ)
			} else if srv, err := resolveServer(ctx, j.resolver); err != nil {
				a = DNSAnswer{Status: "ERROR", Error: err.Error()}
			} else {
				a = wireLookup(ctx, srv, spec.Name, j.typ)
			}
			a.Resolver, a.Type, a.Ms = j.resolver, j.typ, ms(t0, time.Now())
			for k := range a.Records {
				if a.Records[k].Type == "A" || a.Records[k].Type == "AAAA" {
					a.Records[k].Cloudflare = IsCloudflareIP(a.Records[k].Data)
				}
			}
			res.Answers[i] = a
		}()
	}
	wg.Wait()
	res.Summary = summariseDNS(res)
	res.Flags = dnsFlags(res)
	checksDone()
	return res
}

func systemLookup(ctx context.Context, name, typ string) DNSAnswer {
	r := net.DefaultResolver
	a := DNSAnswer{Status: "NOERROR"}
	fail := func(err error) DNSAnswer {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			a.Status = "NXDOMAIN/NODATA"
			return a
		}
		a.Status = "ERROR"
		a.Error = err.Error()
		return a
	}
	switch typ {
	case "A", "AAAA":
		ips, err := r.LookupIPAddr(ctx, name)
		if err != nil {
			return fail(err)
		}
		for _, ip := range ips {
			is4 := ip.IP.To4() != nil
			if (typ == "A") == is4 {
				a.Records = append(a.Records, DNSRecord{Name: name, Type: typ, Data: ip.IP.String()})
			}
		}
	case "CNAME":
		c, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return fail(err)
		}
		if c = strings.TrimSuffix(c, "."); c != "" && !strings.EqualFold(c, name) {
			a.Records = append(a.Records, DNSRecord{Name: name, Type: "CNAME", Data: c})
		}
	case "NS":
		ns, err := r.LookupNS(ctx, name)
		if err != nil {
			return fail(err)
		}
		for _, n := range ns {
			a.Records = append(a.Records, DNSRecord{Name: name, Type: "NS", Data: strings.TrimSuffix(n.Host, ".")})
		}
	case "MX":
		mx, err := r.LookupMX(ctx, name)
		if err != nil {
			return fail(err)
		}
		for _, m := range mx {
			a.Records = append(a.Records, DNSRecord{Name: name, Type: "MX", Data: fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(m.Host, "."))})
		}
	case "TXT":
		txt, err := r.LookupTXT(ctx, name)
		if err != nil {
			return fail(err)
		}
		for _, t := range txt {
			a.Records = append(a.Records, DNSRecord{Name: name, Type: "TXT", Data: t})
		}
	default:
		a.Status = "n/a"
		a.Error = "system resolver cannot query " + typ + "; use cloudflare, google or authoritative"
	}
	return a
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
	Authority []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Authority"`
}

var dohClient = &http.Client{Timeout: 8 * time.Second}

func dohLookup(ctx context.Context, endpoint, name, typ string) DNSAnswer {
	var a DNSAnswer
	q := url.Values{"name": {name}, "type": {typ}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	req.Header.Set("Accept", "application/dns-json")
	resp, err := dohClient.Do(req)
	if err != nil {
		a.Status, a.Error = "ERROR", cleanErr(err)
		return a
	}
	defer resp.Body.Close()
	var dr dohResponse
	if err := json.NewDecoder(resp.Body).Decode(&dr); err != nil {
		a.Status, a.Error = "ERROR", "bad DoH response: "+err.Error()
		return a
	}
	a.Status = dnsRcodes[dr.Status]
	if a.Status == "" {
		a.Status = fmt.Sprintf("RCODE%d", dr.Status)
	}
	for _, r := range dr.Answer {
		a.Records = append(a.Records, DNSRecord{Name: strings.TrimSuffix(r.Name, "."), Type: dnsTypeName(r.Type), TTL: r.TTL, Data: strings.TrimSuffix(r.Data, ".")})
	}
	return a
}

var nsProviders = []struct{ suffix, name string }{
	{".ns.cloudflare.com", "Cloudflare"}, {".cloudflare.com", "Cloudflare"}, {".foundationdns.", "Cloudflare"}, {"awsdns-", "Amazon Route 53"}, {".azure-dns.", "Azure DNS"},
	{"googledomains.com", "Google Domains"}, {"ns-cloud-", "Google Cloud DNS"}, {".akam.net", "Akamai Edge DNS"},
	{".dynect.net", "Oracle Dyn"}, {".ultradns.", "UltraDNS"}, {".nsone.net", "NS1"},
	{".domaincontrol.com", "GoDaddy"}, {".registrar-servers.com", "Namecheap"}, {".vercel-dns.com", "Vercel"},
	{".nsone.net", "NS1"}, {".dnsimple", "DNSimple"}, {".digitalocean.com", "DigitalOcean"}, {".linode.com", "Linode"},
	{".hetzner.com", "Hetzner"}, {".ovh.net", "OVH"}, {".gandi.net", "Gandi"}, {".netlify.com", "Netlify"},
}

var cnameProviders = []struct{ suffix, name string }{
	{".cdn.cloudflare.net", "Cloudflare (partial/CNAME setup)"}, {".pages.dev", "Cloudflare Pages"},
	{".workers.dev", "Cloudflare Workers"}, {".cloudflare.net", "Cloudflare"}, {".cloudfront.net", "Amazon CloudFront"},
	{".edgekey.net", "Akamai"}, {".akamaiedge.net", "Akamai"}, {".edgesuite.net", "Akamai"},
	{".fastly.net", "Fastly"}, {".fastlylb.net", "Fastly"}, {".azurefd.net", "Azure Front Door"},
	{".azureedge.net", "Azure CDN"}, {".trafficmanager.net", "Azure Traffic Manager"},
	{".vercel-dns.com", "Vercel"}, {".vercel.app", "Vercel"}, {".netlify.app", "Netlify"},
	{".herokudns.com", "Heroku"}, {".github.io", "GitHub Pages"}, {".elb.amazonaws.com", "AWS ELB"},
	{".incapdns.net", "Imperva"}, {".sucuri.net", "Sucuri"}, {".b-cdn.net", "Bunny CDN"},
	{".shopify.com", "Shopify"}, {".wpengine.com", "WP Engine"}, {".squarespace.com", "Squarespace"},
}

func matchProvider(host string, list []struct{ suffix, name string }) string {
	h := strings.ToLower(host)
	for _, p := range list {
		if strings.Contains(h, p.suffix) {
			return p.name
		}
	}
	return ""
}

func summariseDNS(r *DNSResult) DNSSummary {
	var s DNSSummary
	ipSet := map[string]map[string]bool{} // type|resolver -> ips
	seenIP := map[string]bool{}
	seenNS := map[string]bool{}
	seenCN := map[string]bool{}
	for _, a := range r.Answers {
		for _, rec := range a.Records {
			switch rec.Type {
			case "A", "AAAA":
				if a.Type != rec.Type {
					break // e.g. CNAME target records inside another answer
				}
				key := rec.Type + "|" + a.Resolver
				if ipSet[key] == nil {
					ipSet[key] = map[string]bool{}
				}
				ipSet[key][rec.Data] = true
				if !seenIP[rec.Data] {
					seenIP[rec.Data] = true
					s.IPs = append(s.IPs, rec.Data)
				}
				if rec.Cloudflare {
					s.CloudflareIPs = true
				}
			case "CNAME":
				if !seenCN[rec.Data] {
					seenCN[rec.Data] = true
					s.CNAMEChain = append(s.CNAMEChain, rec.Data)
				}
			case "NS":
				if !seenNS[rec.Data] {
					seenNS[rec.Data] = true
					s.Nameservers = append(s.Nameservers, rec.Data)
				}
			case "HTTPS":
				if strings.Contains(rec.Data, "ech=") {
					s.ECH = true
				}
				if i := strings.Index(rec.Data, "alpn="); i >= 0 {
					s.HTTPSRecordALPN = strings.Fields(rec.Data[i+5:])[0]
				}
			}
		}
	}
	sort.Strings(s.Nameservers)
	for _, ns := range s.Nameservers {
		if p := matchProvider(ns, nsProviders); p != "" {
			s.NSProvider = p
			break
		}
	}
	for _, c := range s.CNAMEChain {
		if p := matchProvider(c, cnameProviders); p != "" {
			s.CNAMEProvider = p
			break
		}
	}
	// Disagreement: compare IP sets per type between resolvers that returned any.
	first := map[string]map[string]bool{}
	for key, set := range ipSet {
		typ, _, _ := strings.Cut(key, "|")
		f, ok := first[typ]
		if !ok {
			first[typ] = set
			continue
		}
		if len(set) != len(f) {
			s.ResolversDisagree = true
		}
		for ip := range set {
			if !f[ip] {
				s.ResolversDisagree = true
			}
		}
	}
	return s
}

func dnsFlags(r *DNSResult) []Flag {
	var f []Flag
	s := r.Summary
	if len(s.IPs) == 0 {
		f = append(f, Flag{"bad", "No A/AAAA records"})
	}
	if s.CloudflareIPs {
		f = append(f, Flag{"ok", "Proxied through Cloudflare (orange cloud)"})
	} else if len(s.IPs) > 0 && s.NSProvider == "Cloudflare" {
		f = append(f, Flag{"warn", "Cloudflare DNS but IPs not in Cloudflare ranges (DNS-only / grey cloud)"})
	}
	if s.NSProvider != "" {
		f = append(f, Flag{"info", "Nameservers: " + s.NSProvider})
	}
	if s.CNAMEProvider != "" {
		f = append(f, Flag{"info", "CNAME → " + s.CNAMEProvider})
	}
	if s.ECH {
		f = append(f, Flag{"ok", "ECH config published in HTTPS record"})
	}
	if s.HTTPSRecordALPN != "" {
		f = append(f, Flag{"info", "HTTPS record alpn=" + s.HTTPSRecordALPN})
	}
	if s.ResolversDisagree {
		f = append(f, Flag{"warn", "Resolvers returned different IPs (GeoDNS, load balancing or propagation)"})
	}
	for _, a := range r.Answers {
		if a.Status == "NXDOMAIN" {
			f = append(f, Flag{"bad", "NXDOMAIN from " + a.Resolver})
			break
		}
	}
	return f
}
