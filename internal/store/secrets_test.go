package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeepSecretsSetting(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if st.KeepSecrets() {
		t.Fatal("default must be off (redact)")
	}
	// Other preferences in settings.json survive a toggle.
	if err := os.WriteFile(filepath.Join(st.Dir, "settings.json"), []byte(`{"other":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.SetKeepSecrets(true); err != nil {
		t.Fatal(err)
	}
	if !st.KeepSecrets() {
		t.Error("toggle on not persisted")
	}
	b, _ := os.ReadFile(filepath.Join(st.Dir, "settings.json"))
	if !strings.Contains(string(b), `"other"`) {
		t.Errorf("unrelated setting dropped: %s", b)
	}
	if err := st.SetKeepSecrets(false); err != nil || st.KeepSecrets() {
		t.Errorf("toggle off: %v", err)
	}
	// A corrupt file reads as the default.
	_ = os.WriteFile(filepath.Join(st.Dir, "settings.json"), []byte(`{`), 0o644)
	if st.KeepSecrets() {
		t.Error("corrupt settings must read as default")
	}
}

func TestCleanPrefixes(t *testing.T) {
	cases := []struct {
		in   []string
		want string
		err  string
	}{
		{[]string{"203.0.113.77/24, 198.51.100.7", "2001:DB8:1::/48\n203.0.113.0/24"}, "203.0.113.0/24 198.51.100.7/32 2001:db8:1::/48", ""},
		{[]string{"[2001:db8::1]"}, "2001:db8::1/128", ""},
		{nil, "", ""},
		{[]string{"203.0.113.0/33"}, "", "not a valid CIDR"},
		{[]string{"example.com"}, "", "not a valid CIDR or IP"},
		{[]string{"0.0.0.0/0"}, "", "too wide"},
		{[]string{"2000::/3"}, "", "too wide"},
	}
	for _, c := range cases {
		got, err := cleanPrefixes(c.in)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%v: err = %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%v: got %v %v, want %q", c.in, got, err, c.want)
		}
	}
}

func TestSaveCustomerEdgePrefixes(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.SaveCustomer(Customer{Name: "Acme", EdgePrefixes: []string{"203.0.113.9/24"}})
	if err != nil || len(c.EdgePrefixes) != 1 || c.EdgePrefixes[0] != "203.0.113.0/24" {
		t.Fatalf("saved %+v %v", c, err)
	}
	if _, err := st.SaveCustomer(Customer{Name: "Acme", EdgePrefixes: []string{"nope"}}); err == nil {
		t.Error("invalid prefix must be rejected")
	}
	got, _ := st.GetCustomer("acme")
	if len(got.EdgePrefixes) != 1 {
		t.Errorf("rejected save must not overwrite: %+v", got)
	}
}
