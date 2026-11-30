package store

import "testing"

func TestCustomerCRUDAndActive(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.SaveCustomer(Customer{Name: "Acme Corp", CFProfile: "acme", Zones: []string{"acme.com", "acme.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "acme-corp" {
		t.Errorf("id = %q, want acme-corp", c.ID)
	}
	if len(c.Zones) != 1 {
		t.Errorf("duplicate zone not de-duped: %v", c.Zones)
	}
	if err := st.SetActiveCustomer("acme-corp"); err != nil {
		t.Fatal(err)
	}
	if st.ActiveCustomer() != "acme-corp" {
		t.Errorf("active = %q", st.ActiveCustomer())
	}
	if err := st.SetActiveCustomer("ghost"); err == nil {
		t.Error("setting a non-existent customer active should fail")
	}
	snap := map[string]any{"zones": 3}
	if err := st.SaveCustomerData("acme-corp", snap); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	ok, err := st.LoadCustomerData("acme-corp", &out)
	if err != nil || !ok {
		t.Fatalf("load data ok=%v err=%v", ok, err)
	}
	if err := st.DeleteCustomer("acme-corp"); err != nil {
		t.Fatal(err)
	}
	if st.ActiveCustomer() != "" {
		t.Error("deleting the active customer should clear active")
	}
	if cs, _ := st.ListCustomers(); len(cs) != 0 {
		t.Errorf("want 0 customers after delete, got %d", len(cs))
	}
}

func TestHistoryCustomerFilter(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(Entry{Kind: "request", Title: "a", Customer: "acme"}, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Save(Entry{Kind: "request", Title: "b"}, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if es, _ := st.List(ListOptions{Customer: "acme"}); len(es) != 1 || es[0].Customer != "acme" {
		t.Errorf("customer filter: got %d entries", len(es))
	}
	if es, _ := st.List(ListOptions{Customer: "-"}); len(es) != 1 || es[0].Customer != "" {
		t.Errorf("no-customer filter: got %d entries", len(es))
	}
	if es, _ := st.List(ListOptions{}); len(es) != 2 {
		t.Errorf("no filter: got %d entries", len(es))
	}
}
