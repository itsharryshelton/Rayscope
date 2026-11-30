package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// settings.json holds user preferences shared by the app, CLI and MCP
// server. It is read and written as a key/value map so preferences added
// elsewhere are preserved.
func (s *Store) settingsPath() string { return filepath.Join(s.Dir, "settings.json") }

func (s *Store) readSettings() map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	if b, err := os.ReadFile(s.settingsPath()); err == nil {
		if json.Unmarshal(b, &m) != nil {
			m = map[string]json.RawMessage{}
		}
	}
	return m
}

// KeepSecrets reports whether history keeps credentials verbatim. The default
// (false) is to redact Authorization/Cookie/API-key header values, cookie
// values, curl credentials and sensitive URL parameters before saving.
func (s *Store) KeepSecrets() bool {
	var on bool
	if raw, ok := s.readSettings()["keepSecrets"]; ok {
		_ = json.Unmarshal(raw, &on)
	}
	return on
}

// SetKeepSecrets turns keeping secrets in history on or off. It affects runs
// saved afterwards only.
func (s *Store) SetKeepSecrets(on bool) error {
	m := s.readSettings()
	m["keepSecrets"], _ = json.Marshal(on)
	return writeAtomic(s.settingsPath(), m)
}

// RewriteHistory calls fn for every history entry (with its data) and saves
// the entries fn reports as changed. It returns how many were rewritten.
func (s *Store) RewriteHistory(fn func(e *Entry) bool) (int, error) {
	files, err := filepath.Glob(filepath.Join(s.Dir, "history", "*.json"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range files {
		e, err := s.Get(strings.TrimSuffix(filepath.Base(f), ".json"))
		if err != nil || !fn(e) {
			continue
		}
		if err := writeAtomic(f, e); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
