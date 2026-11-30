package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Customer is an engagement context. Runs made while a customer is active are
// tagged with its id, and its Cloudflare data is pulled through the cf CLI
// using the named cf auth profile (Rayscope itself stores no credentials).
type Customer struct {
	ID        string     `json:"id"`
	Name      string     `json:"name" jsonschema:"display name"`
	CFProfile string     `json:"cfProfile,omitempty" jsonschema:"cf CLI auth profile name (cf auth create <name>)"`
	AccountID string     `json:"accountId,omitempty" jsonschema:"Cloudflare account id; needed when the profile can see several accounts"`
	Zones     []string   `json:"zones,omitempty" jsonschema:"zone names to pull; empty = every zone in the account"`
	Scope     []string   `json:"scope,omitempty" jsonschema:"extra in-scope hosts or origin IPs added by hand"`
	Notes     string     `json:"notes,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
	LastPull  *time.Time `json:"lastPull,omitempty"`
	Summary   string     `json:"summary,omitempty"` // one line from the last pull

	// EdgePrefixes are the customer's own prefixes served by Cloudflare (BYOIP,
	// Magic Transit, Spectrum): treated as Cloudflare's edge, not an origin.
	EdgePrefixes []string `json:"edgePrefixes,omitempty" jsonschema:"extra CIDRs Cloudflare serves for this customer (BYOIP / Magic Transit / Spectrum); treated as Cloudflare edge"`
}

func (s *Store) customerPath(id, suffix string) (string, error) {
	if !safeID.MatchString(id) {
		return "", fmt.Errorf("invalid customer id %q", id)
	}
	return filepath.Join(s.Dir, "customers", id+suffix), nil
}

// ListCustomers returns all customers sorted by name.
func (s *Store) ListCustomers() ([]Customer, error) {
	files, err := filepath.Glob(filepath.Join(s.Dir, "customers", "*.json"))
	if err != nil {
		return nil, err
	}
	out := []Customer{}
	for _, f := range files {
		if strings.HasSuffix(f, ".cf.json") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var c Customer
		if json.Unmarshal(b, &c) != nil {
			continue
		}
		c.ID = strings.TrimSuffix(filepath.Base(f), ".json")
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// GetCustomer loads one customer.
func (s *Store) GetCustomer(id string) (*Customer, error) {
	p, err := s.customerPath(id, ".json")
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("customer %s not found", id)
		}
		return nil, err
	}
	var c Customer
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("customer %s: %w", id, err)
	}
	c.ID = id
	return &c, nil
}

// SaveCustomer creates or replaces a customer. ID defaults to a slug of the name.
func (s *Store) SaveCustomer(c Customer) (*Customer, error) {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return nil, errors.New("customer name is required")
	}
	if c.ID == "" {
		c.ID = Slug(c.Name)
	}
	c.CFProfile = strings.TrimSpace(c.CFProfile)
	c.AccountID = strings.TrimSpace(c.AccountID)
	c.Zones = cleanList(c.Zones, true)
	c.Scope = cleanList(c.Scope, true)
	var err error
	if c.EdgePrefixes, err = cleanPrefixes(c.EdgePrefixes); err != nil {
		return nil, err
	}
	now := time.Now()
	if old, err := s.GetCustomer(c.ID); err == nil {
		c.CreatedAt = old.CreatedAt
		if c.LastPull == nil {
			c.LastPull, c.Summary = old.LastPull, firstNonBlank(c.Summary, old.Summary)
		}
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	p, err := s.customerPath(c.ID, ".json")
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(p, c); err != nil {
		return nil, err
	}
	return &c, nil
}

// DeleteCustomer removes a customer and its pulled data. History entries keep
// their customer tag.
func (s *Store) DeleteCustomer(id string) error {
	p, err := s.customerPath(id, ".json")
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	if d, err := s.customerPath(id, ".cf.json"); err == nil {
		_ = os.Remove(d)
	}
	if d, err := s.customerHistDir(id); err == nil {
		_ = os.RemoveAll(d)
	}
	if s.ActiveCustomer() == id {
		_ = s.SetActiveCustomer("")
	}
	return nil
}

// SaveCustomerData stores the customer's pulled Cloudflare snapshot.
func (s *Store) SaveCustomerData(id string, v any) error {
	p, err := s.customerPath(id, ".cf.json")
	if err != nil {
		return err
	}
	return writeAtomic(p, v)
}

// LoadCustomerData reads the customer's snapshot into out. It returns false
// (and no error) when nothing has been pulled yet.
func (s *Store) LoadCustomerData(id string, out any) (bool, error) {
	p, err := s.customerPath(id, ".cf.json")
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, json.Unmarshal(b, out)
}

// state is small cross-process state shared by the app, CLI and MCP server.
type state struct {
	ActiveCustomer string `json:"activeCustomer,omitempty"`
}

func (s *Store) statePath() string { return filepath.Join(s.Dir, "state.json") }

func (s *Store) readState() state {
	var st state
	if b, err := os.ReadFile(s.statePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// ActiveCustomer returns the id of the active customer, or "".
func (s *Store) ActiveCustomer() string { return s.readState().ActiveCustomer }

// SetActiveCustomer sets (or with "" clears) the active customer.
func (s *Store) SetActiveCustomer(id string) error {
	if id != "" {
		if _, err := s.GetCustomer(id); err != nil {
			return err
		}
	}
	st := s.readState()
	st.ActiveCustomer = id
	return writeAtomic(s.statePath(), st)
}

func cleanList(in []string, lower bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
			p = strings.TrimSuffix(strings.TrimSpace(p), ".")
			if lower {
				p = strings.ToLower(p)
			}
			if p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func firstNonBlank(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
