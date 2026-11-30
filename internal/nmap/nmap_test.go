package nmap

import (
	"strings"
	"testing"
)

func TestValidateTarget(t *testing.T) {
	ok := []string{"1.2.3.4", "example.com", "a.b.example.co.uk", "203.0.113.0/24", "2606:4700::1", "2606:4700::/120"}
	for _, s := range ok {
		if err := ValidateTarget(s); err != nil {
			t.Errorf("ValidateTarget(%q) = %v, want nil", s, err)
		}
	}
	bad := []string{"", "-oX", "10.0.0.0/8", "1.2.3.4/16", "exa mple.com", "http://x", "a;b", "$(x)"}
	for _, s := range bad {
		if err := ValidateTarget(s); err == nil {
			t.Errorf("ValidateTarget(%q) = nil, want error", s)
		}
	}
}

func TestArgs(t *testing.T) {
	a, err := Args(Spec{Targets: []string{"example.com"}, Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(a, " ")
	for _, want := range []string{"-sT", "-Pn", "--unprivileged", "-oX -", "--", "example.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args %q missing %q", joined, want)
		}
	}
	if a[len(a)-1] != "example.com" {
		t.Errorf("target should be last, got %q", a[len(a)-1])
	}
}

func TestArgsExplicitPortsOverrideProfile(t *testing.T) {
	a, err := Args(Spec{Targets: []string{"1.2.3.4"}, Profile: "full", Ports: "80,443,8000-8100"})
	if err != nil {
		t.Fatal(err)
	}
	j := strings.Join(a, " ")
	if !strings.Contains(j, "-p 80,443,8000-8100") {
		t.Errorf("explicit ports not used: %q", j)
	}
	if strings.Contains(j, "1-65535") {
		t.Errorf("profile ports should be overridden: %q", j)
	}
}

func TestArgsRejects(t *testing.T) {
	cases := []Spec{
		{Targets: nil},
		{Targets: []string{"1.2.3.4"}, Ports: "99999"},
		{Targets: []string{"1.2.3.4"}, Ports: "80;rm"},
		{Targets: []string{"1.2.3.4"}, Scripts: []string{"evil"}},
		{Targets: []string{"1.2.3.4"}, Profile: "nope"},
		{Targets: []string{"1.2.3.4", "2606:4700::1"}},
	}
	for i, c := range cases {
		if _, err := Args(c); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestParseAndClassify(t *testing.T) {
	xml := `<?xml version="1.0"?><nmaprun version="7.99">
<host><status state="up" reason="syn-ack"/>
<address addr="203.0.113.10" addrtype="ipv4"/>
<hostnames><hostname name="origin.example.com"/></hostnames>
<ports>
<extraports state="closed" count="998"/>
<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="mysql" product="MySQL" version="8.0"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" tunnel="ssl"/><script id="ssl-cert" output="Subject: CN=example.com"/></port>
</ports></host></nmaprun>`
	var r Result
	if err := Parse([]byte(xml), &r); err != nil {
		t.Fatal(err)
	}
	if r.NmapVersion != "7.99" || len(r.Hosts) != 1 {
		t.Fatalf("unexpected parse: ver=%q hosts=%d", r.NmapVersion, len(r.Hosts))
	}
	h := r.Hosts[0]
	if h.Closed != 998 || len(h.Ports) != 2 {
		t.Fatalf("host summary wrong: closed=%d ports=%d", h.Closed, len(h.Ports))
	}
	var mysql *Port
	for i := range h.Ports {
		if h.Ports[i].Port == 3306 {
			mysql = &h.Ports[i]
		}
	}
	if mysql == nil || mysql.Risk != "bad" {
		t.Errorf("mysql should be high-risk, got %+v", mysql)
	}
	if r.OpenPorts() != 2 {
		t.Errorf("OpenPorts = %d, want 2", r.OpenPorts())
	}
}

func TestClassifyCloudflareEdge(t *testing.T) {
	risk, note := classify(443, true)
	if risk != "info" || !strings.Contains(note, "edge") {
		t.Errorf("CF edge 443 = %q/%q", risk, note)
	}
	risk, _ = classify(443, false)
	if risk != "warn" {
		t.Errorf("direct 443 should be warn, got %q", risk)
	}
}
