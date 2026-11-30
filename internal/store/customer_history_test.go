package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCustomerDataHistoryRing(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveCustomer(Customer{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	// Nothing to archive before the first pull.
	if err := st.ArchiveCustomerData("acme"); err != nil {
		t.Fatal(err)
	}
	if vs, _ := st.CustomerDataVersions("acme"); len(vs) != 0 {
		t.Fatalf("versions before any pull = %v", vs)
	}
	cur := filepath.Join(st.Dir, "customers", "acme.cf.json")
	base := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	for i := 0; i < CustomerDataKeep+2; i++ {
		if err := st.ArchiveCustomerData("acme"); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveCustomerData("acme", map[string]int{"pull": i}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(cur, base.Add(time.Duration(i)*time.Hour), base.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	vs, err := st.CustomerDataVersions("acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != CustomerDataKeep {
		t.Fatalf("kept %d versions, want %d: %v", len(vs), CustomerDataKeep, vs)
	}
	if vs[0].Name != "20261101T140000Z.json" || !vs[0].SavedAt.Equal(base.Add(5*time.Hour)) {
		t.Errorf("newest = %+v", vs[0])
	}
	var prev, cur2 map[string]int
	if ok, err := st.LoadCustomerDataVersion("acme", "", &prev); !ok || err != nil || prev["pull"] != 5 {
		t.Errorf("previous = %v ok=%v err=%v, want pull 5", prev, ok, err)
	}
	if ok, err := st.LoadCustomerData("acme", &cur2); !ok || err != nil || cur2["pull"] != 6 {
		t.Errorf("current = %v", cur2)
	}
	if ok, err := st.LoadCustomerDataVersion("acme", vs[4].Name, &prev); !ok || err != nil || prev["pull"] != 1 {
		t.Errorf("oldest kept = %v, want pull 1", prev)
	}
	for _, bad := range []string{"../acme.json", "x.json", "20261101T140000Z.json/../../state.json"} {
		if _, err := st.LoadCustomerDataVersion("acme", bad, &prev); err == nil {
			t.Errorf("version %q should be rejected", bad)
		}
	}
	// The history doesn't show up as a customer, and goes with the customer.
	if cs, _ := st.ListCustomers(); len(cs) != 1 {
		t.Errorf("customers = %v", cs)
	}
	if err := st.DeleteCustomer("acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(st.Dir, "customers", "acme.cfhist")); !os.IsNotExist(err) {
		t.Errorf("history dir should be removed with the customer: %v", err)
	}
}

func TestCustomerDataVersionsSameSecond(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cur := filepath.Join(st.Dir, "customers", "acme.cf.json")
	at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := st.SaveCustomerData("acme", map[string]int{"pull": i}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(cur, at, at); err != nil {
			t.Fatal(err)
		}
		if err := st.ArchiveCustomerData("acme"); err != nil {
			t.Fatal(err)
		}
	}
	vs, _ := st.CustomerDataVersions("acme")
	var newest map[string]int
	if ok, err := st.LoadCustomerDataVersion("acme", "", &newest); !ok || err != nil || newest["pull"] != 2 {
		t.Errorf("newest = %v, want pull 2 (versions %v)", newest, vs)
	}
}
