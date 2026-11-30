// Package nmap runs nmap TCP connect scans (no admin needed) and parses the
// XML report. Targets, ports and scripts are validated and passed as separate
// arguments (never through a shell), and only a fixed set of read-only NSE
// scripts can be requested.
package nmap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/probe"
	"github.com/itsharryshelton/rayscope/internal/procutil"
)

// Spec describes a scan.
type Spec struct {
	Targets        []string `json:"targets" jsonschema:"IPs, hostnames or small CIDRs (IPv4 /24 or narrower)"`
	Profile        string   `json:"profile,omitempty" jsonschema:"web (HTTP/S incl. Cloudflare alt ports), common (web + admin/database ports, default), top100, top1000, full (all 65535)"`
	Ports          string   `json:"ports,omitempty" jsonschema:"explicit TCP ports e.g. 22,80,443,8000-8100 (overrides profile)"`
	ServiceVersion bool     `json:"serviceVersion,omitempty" jsonschema:"nmap -sV service/version detection"`
	Scripts        []string `json:"scripts,omitempty" jsonschema:"safe NSE scripts: ssl-cert http-title http-headers http-server-header ssl-enum-ciphers http-methods banner ssh-hostkey"`
	TimeoutSec     int      `json:"timeoutSec,omitempty" jsonschema:"overall limit in seconds (default 600, max 3600)"`

	// EdgePrefixes are extra CIDRs that are Cloudflare's edge for this
	// customer (BYOIP / Magic Transit / Spectrum), classified like
	// Cloudflare's own ranges. The service fills them from the active customer.
	EdgePrefixes []string `json:"edgePrefixes,omitempty" jsonschema:"extra CIDRs to treat as Cloudflare edge (the customer's BYOIP / Magic Transit / Spectrum prefixes); defaults to the active customer's"`
}

// Profiles maps profile names to port lists ("" means nmap's --top-ports).
var Profiles = []struct {
	Key, Label, Ports string
	Top               int
}{
	{"web", "Web ports (HTTP/S + Cloudflare alt ports)", "80,443,2052,2053,2082,2083,2086,2087,2095,2096,3000,5000,8000,8008,8080,8443,8880,8888,9443", 0},
	{"common", "Web + admin, mail and database ports", "21,22,23,25,53,80,110,111,135,139,143,389,443,445,465,587,993,995,1433,1521,2049,2052,2053,2082,2083,2086,2087,2095,2096,2375,2376,2379,3000,3306,3389,5000,5432,5601,5900,5985,5986,6379,6443,8000,8008,8080,8443,8880,8888,9000,9090,9200,9443,10250,11211,15672,27017", 0},
	{"top100", "nmap top 100 ports", "", 100},
	{"top1000", "nmap top 1000 ports", "", 1000},
	{"full", "All 65535 TCP ports (slow)", "1-65535", 0},
}

// AllowedScripts are read-only NSE scripts that may be requested.
var AllowedScripts = []string{"ssl-cert", "http-title", "http-headers", "http-server-header", "ssl-enum-ciphers", "http-methods", "banner", "ssh-hostkey"}

// Port is one scanned port.
type Port struct {
	Port      int      `json:"port"`
	Protocol  string   `json:"protocol"`
	State     string   `json:"state"`
	Reason    string   `json:"reason,omitempty"`
	Service   string   `json:"service,omitempty"`
	Product   string   `json:"product,omitempty"`
	Version   string   `json:"version,omitempty"`
	ExtraInfo string   `json:"extraInfo,omitempty"`
	Tunnel    string   `json:"tunnel,omitempty"`
	Scripts   []Script `json:"scripts,omitempty"`
	Risk      string   `json:"risk,omitempty"` // bad | warn | info
	Note      string   `json:"note,omitempty"`
}

// Script is NSE output.
type Script struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

// Host is one scanned host.
type Host struct {
	Address      string   `json:"address"`
	Hostnames    []string `json:"hostnames,omitempty"`
	State        string   `json:"state"`
	Reason       string   `json:"reason,omitempty"`
	IsCloudflare bool     `json:"isCloudflare,omitempty"`
	Ports        []Port   `json:"ports"`
	Filtered     int      `json:"filtered,omitempty"` // ports nmap summarised as filtered/closed
	Closed       int      `json:"closed,omitempty"`
}

// Result is a completed scan.
type Result struct {
	Spec        Spec         `json:"spec"`
	StartedAt   time.Time    `json:"startedAt"`
	DurationMs  float64      `json:"durationMs"`
	Command     string       `json:"command"`
	NmapVersion string       `json:"nmapVersion,omitempty"`
	Hosts       []Host       `json:"hosts"`
	Flags       []probe.Flag `json:"flags,omitempty"`
	Error       string       `json:"error,omitempty"`
	Stderr      string       `json:"stderr,omitempty"`
}

// OpenPorts counts open ports across hosts.
func (r *Result) OpenPorts() int {
	n := 0
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			if p.State == "open" {
				n++
			}
		}
	}
	return n
}

// Status says whether nmap is available.
type Status struct {
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Find locates nmap: RAYSCOPE_NMAP, PATH, then the Windows installer paths.
func Find() (string, error) {
	if p := os.Getenv("RAYSCOPE_NMAP"); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("nmap"); err == nil {
		return p, nil
	}
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		if d := os.Getenv(env); d != "" {
			p := filepath.Join(d, "Nmap", "nmap.exe")
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	return "", errors.New("nmap not found: install it from https://nmap.org/download (or set RAYSCOPE_NMAP)")
}

// GetStatus reports where nmap is and its version.
func GetStatus(ctx context.Context) Status {
	p, err := Find()
	if err != nil {
		return Status{Error: err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "--version")
	procutil.Hide(cmd)
	out, err := cmd.Output()
	st := Status{Installed: err == nil, Path: p}
	if err != nil {
		st.Error = err.Error()
	}
	if m := regexp.MustCompile(`Nmap version (\S+)`).FindSubmatch(out); m != nil {
		st.Version = string(m[1])
	}
	return st
}

var (
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*\.?$`)
	portsRe = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$`)
)

// ValidateTarget checks one scan target.
func ValidateTarget(t string) error {
	t = strings.TrimSpace(t)
	if t == "" || strings.HasPrefix(t, "-") {
		return fmt.Errorf("invalid target %q", t)
	}
	if strings.Contains(t, "/") {
		p, err := netip.ParsePrefix(t)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q", t)
		}
		if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 120) {
			return fmt.Errorf("CIDR %s is too large (max /24 for IPv4, /120 for IPv6)", t)
		}
		return nil
	}
	if _, err := netip.ParseAddr(strings.Trim(t, "[]")); err == nil {
		return nil
	}
	if !hostRe.MatchString(t) {
		return fmt.Errorf("invalid target %q", t)
	}
	return nil
}

// Args builds the nmap argument list (without the binary).
func Args(spec Spec) ([]string, error) {
	if len(spec.Targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if len(spec.Targets) > 64 {
		return nil, errors.New("too many targets (max 64)")
	}
	args := []string{"-sT", "-Pn", "--unprivileged", "-T4", "--max-retries", "2", "-oX", "-", "--reason", "--open"}
	ipv6 := false
	ports := strings.ReplaceAll(strings.TrimSpace(spec.Ports), " ", "")
	if ports != "" {
		if !portsRe.MatchString(ports) {
			return nil, fmt.Errorf("invalid port list %q (use e.g. 22,80,443,8000-8100)", spec.Ports)
		}
		for _, part := range strings.FieldsFunc(ports, func(r rune) bool { return r == ',' || r == '-' }) {
			if n, _ := strconv.Atoi(part); n < 1 || n > 65535 {
				return nil, fmt.Errorf("port %s out of range", part)
			}
		}
		args = append(args, "-p", ports)
	} else {
		prof := spec.Profile
		if prof == "" {
			prof = "common"
		}
		found := false
		for _, p := range Profiles {
			if p.Key == prof {
				found = true
				if p.Top > 0 {
					args = append(args, "--top-ports", strconv.Itoa(p.Top))
				} else {
					args = append(args, "-p", p.Ports)
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown profile %q", spec.Profile)
		}
	}
	if spec.ServiceVersion {
		args = append(args, "-sV", "--version-light")
	}
	if len(spec.Scripts) > 0 {
		var ok []string
		for _, s := range spec.Scripts {
			s = strings.TrimSpace(s)
			allowed := false
			for _, a := range AllowedScripts {
				if s == a {
					allowed = true
				}
			}
			if !allowed {
				return nil, fmt.Errorf("script %q is not in the allowed list (%s)", s, strings.Join(AllowedScripts, ", "))
			}
			ok = append(ok, s)
		}
		args = append(args, "--script", strings.Join(ok, ","))
	}
	timeout := spec.TimeoutSec
	if timeout <= 0 {
		timeout = 600
	}
	if timeout > 3600 {
		timeout = 3600
	}
	args = append(args, "--host-timeout", strconv.Itoa(timeout)+"s")
	var targets []string
	for _, t := range spec.Targets {
		t = strings.TrimSpace(t)
		if err := ValidateTarget(t); err != nil {
			return nil, err
		}
		bare := strings.Trim(t, "[]")
		if a, err := netip.ParseAddr(bare); err == nil && a.Is6() {
			ipv6 = true
		} else if p, err := netip.ParsePrefix(bare); err == nil && p.Addr().Is6() {
			ipv6 = true
		}
		targets = append(targets, bare)
	}
	if ipv6 {
		for _, t := range targets {
			if a, err := netip.ParseAddr(t); err == nil && a.Is4() {
				return nil, errors.New("nmap can't mix IPv4 and IPv6 targets in one scan; run them separately")
			}
		}
		args = append(args, "-6")
	}
	args = append(args, "--")
	return append(args, targets...), nil
}

// Run executes the scan.
func Run(ctx context.Context, spec Spec) *Result {
	res := &Result{Spec: spec, StartedAt: time.Now(), Hosts: []Host{}}
	defer func() { res.DurationMs = float64(time.Since(res.StartedAt).Microseconds()) / 1000 }()
	bin, err := Find()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	args, err := Args(spec)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Command = "nmap " + strings.Join(args, " ")
	limit := spec.TimeoutSec
	if limit <= 0 {
		limit = 600
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(limit+60)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	procutil.Hide(cmd)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	runErr := cmd.Run()
	res.Stderr = strings.TrimSpace(errb.String())
	if len(res.Stderr) > 2000 {
		res.Stderr = res.Stderr[:2000] + "…"
	}
	if err := Parse(out.Bytes(), res); err != nil {
		if runErr != nil {
			res.Error = "nmap: " + runErr.Error()
		} else {
			res.Error = "parse nmap XML: " + err.Error()
		}
		if res.Stderr != "" {
			res.Error += " — " + firstLine(res.Stderr)
		}
		return res
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.Error = "scan timed out"
	} else if runErr != nil {
		res.Error = "nmap: " + runErr.Error()
	}
	res.Flags = flags(res)
	return res
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return strings.TrimSpace(s)
}

// ---- XML ----

type xRun struct {
	Version string  `xml:"version,attr"`
	Hosts   []xHost `xml:"host"`
}

type xHost struct {
	Status struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"status"`
	Addresses []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Hostnames []struct {
		Name string `xml:"name,attr"`
	} `xml:"hostnames>hostname"`
	Ports struct {
		Extra []struct {
			State string `xml:"state,attr"`
			Count int    `xml:"count,attr"`
		} `xml:"extraports"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State  string `xml:"state,attr"`
				Reason string `xml:"reason,attr"`
			} `xml:"state"`
			Service struct {
				Name      string `xml:"name,attr"`
				Product   string `xml:"product,attr"`
				Version   string `xml:"version,attr"`
				ExtraInfo string `xml:"extrainfo,attr"`
				Tunnel    string `xml:"tunnel,attr"`
			} `xml:"service"`
			Scripts []struct {
				ID     string `xml:"id,attr"`
				Output string `xml:"output,attr"`
			} `xml:"script"`
		} `xml:"port"`
	} `xml:"ports"`
}

// Parse fills res.Hosts and NmapVersion from nmap -oX output.
func Parse(data []byte, res *Result) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return errors.New("no XML output")
	}
	var x xRun
	if err := xml.Unmarshal(data, &x); err != nil {
		return err
	}
	res.NmapVersion = x.Version
	extraEdge, _ := probe.ParsePrefixes(res.Spec.EdgePrefixes)
	for _, xh := range x.Hosts {
		h := Host{State: xh.Status.State, Reason: xh.Status.Reason, Ports: []Port{}}
		for _, a := range xh.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" {
				h.Address = a.Addr
			}
		}
		h.IsCloudflare = probe.IsEdgeIP(h.Address, extraEdge)
		for _, hn := range xh.Hostnames {
			h.Hostnames = append(h.Hostnames, hn.Name)
		}
		for _, e := range xh.Ports.Extra {
			if e.State == "closed" {
				h.Closed += e.Count
			} else {
				h.Filtered += e.Count
			}
		}
		for _, xp := range xh.Ports.Ports {
			p := Port{Port: xp.PortID, Protocol: xp.Protocol, State: xp.State.State, Reason: xp.State.Reason,
				Service: xp.Service.Name, Product: xp.Service.Product, Version: xp.Service.Version, ExtraInfo: xp.Service.ExtraInfo, Tunnel: xp.Service.Tunnel}
			for _, s := range xp.Scripts {
				p.Scripts = append(p.Scripts, Script{ID: s.ID, Output: strings.TrimSpace(s.Output)})
			}
			if p.State == "open" {
				p.Risk, p.Note = classify(p.Port, h.IsCloudflare)
			}
			h.Ports = append(h.Ports, p)
		}
		sort.Slice(h.Ports, func(i, j int) bool { return h.Ports[i].Port < h.Ports[j].Port })
		res.Hosts = append(res.Hosts, h)
	}
	return nil
}

var cfProxyPorts = map[int]bool{80: true, 443: true, 2052: true, 2053: true, 2082: true, 2083: true, 2086: true, 2087: true, 2095: true, 2096: true, 8080: true, 8443: true, 8880: true}

func classify(port int, cfIP bool) (risk, note string) {
	if cfIP {
		if cfProxyPorts[port] {
			return "info", "Cloudflare proxy port (this is the edge, not the origin)"
		}
		return "info", "open on a Cloudflare IP"
	}
	switch port {
	case 80, 443, 8080, 8443, 8000, 8008, 8888, 9443, 3000, 5000, 8880, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096:
		return "warn", "web port reachable directly; behind Cloudflare it should only accept Cloudflare IPs (or require AOP/mTLS or a Tunnel)"
	case 22:
		return "warn", "SSH reachable from the internet"
	case 21, 23:
		return "bad", "plaintext remote access (FTP/Telnet)"
	case 3306, 5432, 1433, 1521, 27017, 6379, 9200, 11211, 2379, 5601, 15672:
		return "bad", "database / data store or its admin UI reachable from the internet"
	case 3389, 5900, 5985, 5986:
		return "bad", "remote desktop / WinRM reachable from the internet"
	case 2375, 2376, 6443, 10250:
		return "bad", "container / Kubernetes control API reachable from the internet"
	case 135, 139, 445, 111, 2049:
		return "bad", "RPC / file sharing reachable from the internet"
	case 25, 465, 587, 110, 143, 993, 995:
		return "info", "mail service (often legitimately public; check it doesn't share the web origin's IP)"
	case 53:
		return "info", "DNS service"
	}
	return "warn", "unexpected open port"
}

func flags(r *Result) []probe.Flag {
	var fs []probe.Flag
	add := func(l, f string, a ...any) { fs = append(fs, probe.Flag{Level: l, Text: fmt.Sprintf(f, a...)}) }
	up := 0
	for _, h := range r.Hosts {
		if h.State == "up" {
			up++
		}
		if h.IsCloudflare {
			add("info", "%s is a Cloudflare edge IP — this scans Cloudflare, not the origin", h.Address)
		}
	}
	open := r.OpenPorts()
	bad, warn := 0, 0
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			switch p.Risk {
			case "bad":
				bad++
			case "warn":
				warn++
			}
		}
	}
	if open == 0 {
		add("ok", "No open ports found on %s — filtered or closed", strings.Join(r.Spec.Targets, ", "))
	} else {
		add("info", "%d open port(s) on %d host(s)", open, up)
	}
	if bad > 0 {
		add("bad", "%d high-risk service(s) exposed", bad)
	}
	if warn > 0 {
		add("warn", "%d service(s) reachable that should normally be firewalled", warn)
	}
	return fs
}
