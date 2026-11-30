package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/itsharryshelton/rayscope/internal/suite"
)

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// Slug makes a filesystem-safe id from a name.
func Slug(name string) string {
	s := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if s == "" {
		s = "suite"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

func (s *Store) suitePath(id string) (string, error) {
	if !safeID.MatchString(id) {
		return "", fmt.Errorf("invalid suite id %q", id)
	}
	return filepath.Join(s.Dir, "suites", id+".json"), nil
}

// SuiteMeta is a suite listing row.
type SuiteMeta struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Tests       int       `json:"tests"`
	CreatedBy   string    `json:"createdBy,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// ListSuites returns all suites sorted by name.
func (s *Store) ListSuites() ([]SuiteMeta, error) {
	files, err := filepath.Glob(filepath.Join(s.Dir, "suites", "*.json"))
	if err != nil {
		return nil, err
	}
	out := []SuiteMeta{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var su suite.Suite
		if err := json.Unmarshal(b, &su); err != nil {
			out = append(out, SuiteMeta{ID: strings.TrimSuffix(filepath.Base(f), ".json"), Name: filepath.Base(f) + " (invalid JSON: " + err.Error() + ")"})
			continue
		}
		su.ID = strings.TrimSuffix(filepath.Base(f), ".json")
		out = append(out, SuiteMeta{ID: su.ID, Name: su.Name, Description: su.Description, Tests: len(su.Tests), CreatedBy: su.CreatedBy, UpdatedAt: su.UpdatedAt})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// GetSuite loads one suite.
func (s *Store) GetSuite(id string) (*suite.Suite, error) {
	p, err := s.suitePath(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("suite %s not found", id)
		}
		return nil, err
	}
	var su suite.Suite
	if err := json.Unmarshal(b, &su); err != nil {
		return nil, fmt.Errorf("suite %s: %w", id, err)
	}
	su.ID = id
	return &su, nil
}

// SaveSuite creates or replaces a suite. ID defaults to a slug of the name.
func (s *Store) SaveSuite(su suite.Suite, author string) (*suite.Suite, error) {
	if strings.TrimSpace(su.Name) == "" {
		return nil, errors.New("suite name is required")
	}
	if su.ID == "" {
		su.ID = Slug(su.Name)
	}
	if su.CreatedBy == "" {
		su.CreatedBy = author
	}
	if su.Tests == nil {
		su.Tests = []suite.Test{}
	}
	for i, t := range su.Tests {
		if strings.TrimSpace(t.Name) == "" {
			su.Tests[i].Name = fmt.Sprintf("Test %d", i+1)
		}
	}
	su.UpdatedAt = time.Now()
	p, err := s.suitePath(su.ID)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(p, su); err != nil {
		return nil, err
	}
	return &su, nil
}

// DeleteSuite removes a suite.
func (s *Store) DeleteSuite(id string) error {
	p, err := s.suitePath(id)
	if err != nil {
		return err
	}
	return os.Remove(p)
}
