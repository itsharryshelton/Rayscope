package nmap

import "testing"

const edgeXML = `<?xml version="1.0"?>
<nmaprun version="7.95">
<host><status state="up" reason="user-set"/><address addr="203.0.113.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port></ports></host>
<host><status state="up" reason="user-set"/><address addr="198.51.100.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port></ports></host>
</nmaprun>`

func TestParseCustomerEdgePrefixes(t *testing.T) {
	cases := []struct {
		name      string
		prefixes  []string
		byoipEdge bool
		byoipRisk string
	}{
		{"no prefixes", nil, false, "warn"},
		{"BYOIP prefix", []string{"203.0.113.0/24"}, true, "info"},
	}
	for _, c := range cases {
		res := &Result{Spec: Spec{Targets: []string{"203.0.113.10", "198.51.100.5"}, EdgePrefixes: c.prefixes}}
		if err := Parse([]byte(edgeXML), res); err != nil {
			t.Fatal(err)
		}
		byoip, other := res.Hosts[0], res.Hosts[1]
		if byoip.IsCloudflare != c.byoipEdge || byoip.Ports[0].Risk != c.byoipRisk {
			t.Errorf("%s: BYOIP host edge=%v risk=%q, want %v %q", c.name, byoip.IsCloudflare, byoip.Ports[0].Risk, c.byoipEdge, c.byoipRisk)
		}
		if other.IsCloudflare || other.Ports[0].Risk != "warn" {
			t.Errorf("%s: other host must stay an origin: %+v", c.name, other)
		}
	}
}
