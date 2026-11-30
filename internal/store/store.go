// Package store persists run history and test suites as JSON files so the
// desktop app, CLI and MCP server (Claude Code) all share the same data.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Store is a directory-backed store. Safe for concurrent use by multiple
// processes: each entry is its own file, written atomically.
type Store struct {
	Dir        string
	MaxHistory int
}

// DefaultDir returns $RAYSCOPE_HOME or <UserConfigDir>/Rayscope.
func DefaultDir() string {
	if d := os.Getenv("RAYSCOPE_HOME"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "Rayscope")
}

// Open creates the directory layout if needed.
func Open(dir string) (*Store, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	for _, sub := range []string{"history", "suites", "customers"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	return &Store{Dir: dir, MaxHistory: 1000}, nil
}

// Entry is one saved run.
type Entry struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"` // request | tls | dns | matrix | compare | trace | suite | cf | exposure | nmap
	Title     string          `json:"title"`
	Target    string          `json:"target"`
	Summary   string          `json:"summary"`
	Status    string          `json:"status"`             // ok | warn | bad
	Source    string          `json:"source"`             // app | cli | mcp
	Customer  string          `json:"customer,omitempty"` // customer id active when the run was made
	CreatedAt time.Time       `json:"createdAt"`
	Tags      []string        `json:"tags,omitempty"`
	Notes     []Note          `json:"notes,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// Note is an annotation on an entry (e.g. a review from Claude).
type Note struct {
	Author    string    `json:"author"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"createdAt"`
}

// Meta returns the entry without its data payload.
func (e Entry) Meta() Entry {
	e.Data = nil
	return e
}

func newID(t time.Time) string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return t.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

var safeID = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func (s *Store) historyPath(id string) (string, error) {
	if !safeID.MatchString(id) {
		return "", fmt.Errorf("invalid id %q", id)
	}
	return filepath.Join(s.Dir, "history", id+".json"), nil
}

func writeAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	rb := make([]byte, 6)
	_, _ = rand.Read(rb)
	tmp := path + ".tmp-" + hex.EncodeToString(rb)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Save stores data as a new entry and returns it (without Data).
func (s *Store) Save(e Entry, data any) (Entry, error) {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now()
	}
	if e.ID == "" {
		e.ID = newID(e.CreatedAt)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return e, err
	}
	e.Data = raw
	p, err := s.historyPath(e.ID)
	if err != nil {
		return e, err
	}
	if err := writeAtomic(p, e); err != nil {
		return e, err
	}
	go s.prune()
	return e.Meta(), nil
}

// Get loads a full entry.
func (s *Store) Get(id string) (*Entry, error) {
	p, err := s.historyPath(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("history entry %s not found", id)
		}
		return nil, err
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// ListOptions filters history.
type ListOptions struct {
	Limit    int    `json:"limit,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Query    string `json:"query,omitempty"`
	Customer string `json:"customer,omitempty"` // customer id; "-" for runs with no customer
}

// List returns entry metadata newest first.
func (s *Store) List(opt ListOptions) ([]Entry, error) {
	files, err := filepath.Glob(filepath.Join(s.Dir, "history", "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files))) // ids sort by time
	if opt.Limit <= 0 {
		opt.Limit = 200
	}
	q := strings.ToLower(strings.TrimSpace(opt.Query))
	out := []Entry{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var e Entry
		if json.Unmarshal(b, &e) != nil {
			continue
		}
		if opt.Kind != "" && e.Kind != opt.Kind {
			continue
		}
		if opt.Customer != "" && e.Customer != strings.TrimPrefix(opt.Customer, "-") {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Title+" "+e.Target+" "+e.Summary+" "+strings.Join(e.Tags, " ")+notesText(e.Notes)), q) {
			continue
		}
		out = append(out, e.Meta())
		if len(out) >= opt.Limit {
			break
		}
	}
	return out, nil
}

func notesText(ns []Note) string {
	var b strings.Builder
	for _, n := range ns {
		b.WriteString(" " + n.Text)
	}
	return b.String()
}

// Annotate appends a note to an entry.
func (s *Store) Annotate(id, author, text string) (*Entry, error) {
	e, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	e.Notes = append(e.Notes, Note{Author: author, Text: text, CreatedAt: time.Now()})
	p, _ := s.historyPath(id)
	if err := writeAtomic(p, e); err != nil {
		return nil, err
	}
	m := e.Meta()
	return &m, nil
}

// SetTags replaces an entry's tags.
func (s *Store) SetTags(id string, tags []string) error {
	e, err := s.Get(id)
	if err != nil {
		return err
	}
	e.Tags = tags
	p, _ := s.historyPath(id)
	return writeAtomic(p, e)
}

// Delete removes an entry.
func (s *Store) Delete(id string) error {
	p, err := s.historyPath(id)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// Clear removes all history entries.
func (s *Store) Clear() error {
	files, _ := filepath.Glob(filepath.Join(s.Dir, "history", "*.json"))
	for _, f := range files {
		_ = os.Remove(f)
	}
	return nil
}

func (s *Store) prune() {
	files, _ := filepath.Glob(filepath.Join(s.Dir, "history", "*.json"))
	if len(files) <= s.MaxHistory {
		return
	}
	sort.Strings(files)
	for _, f := range files[:len(files)-s.MaxHistory] {
		_ = os.Remove(f)
	}
}
