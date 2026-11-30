package service

import (
	"bytes"
	"encoding/json"

	"github.com/itsharryshelton/rayscope/internal/redact"
	"github.com/itsharryshelton/rayscope/internal/store"
)

// scrub returns the entry and data as they should be persisted: with
// credentials redacted (see internal/redact) unless the user has turned on
// keeping secrets. The caller's live result is never modified. ok is false
// if the data could not be redacted, in which case nothing must be saved.
func (s *Service) scrub(e store.Entry, data any) (store.Entry, any, bool) {
	if s.Store.KeepSecrets() {
		return e, data, true
	}
	raw, err := redact.JSON(data)
	if err != nil {
		return e, nil, false
	}
	return redactEntry(e), raw, true
}

// redactEntry redacts URLs in an entry's one-line fields. Notes are the
// user's own text and are left alone.
func redactEntry(e store.Entry) store.Entry {
	e.Title = redact.Text(e.Title)
	e.Target = redact.Text(e.Target)
	e.Summary = redact.Text(e.Summary)
	if e.Tags != nil {
		tags := make([]string, len(e.Tags))
		for i, t := range e.Tags {
			tags[i] = redact.Text(t)
		}
		e.Tags = tags
	}
	return e
}

// KeepSecrets reports whether credentials are kept verbatim in history.
func (s *Service) KeepSecrets() bool { return s.Store.KeepSecrets() }

// SetKeepSecrets turns keeping credentials in history on or off (default
// off: redacted). It applies to runs saved afterwards.
func (s *Service) SetKeepSecrets(on bool) error { return s.Store.SetKeepSecrets(on) }

// RedactHistory redacts every entry already in history (runs saved before
// redaction existed, or while secrets were kept) and returns how many
// entries changed.
func (s *Service) RedactHistory() (int, error) {
	return s.Store.RewriteHistory(func(e *store.Entry) bool {
		r := redactEntry(*e)
		changed := r.Title != e.Title || r.Target != e.Target || r.Summary != e.Summary
		for i := range r.Tags {
			changed = changed || r.Tags[i] != e.Tags[i]
		}
		if len(e.Data) > 0 {
			// Redaction re-encodes (sorted keys), so compare with the
			// original re-encoded the same way: only real changes count.
			d, err := redact.Bytes(e.Data)
			if c, cerr := canonical(e.Data); err == nil && cerr == nil && !bytes.Equal(d, c) {
				r.Data, changed = d, true
			}
		}
		*e = r
		return changed
	})
}

func canonical(b []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return nil, err
	}
	return json.Marshal(x)
}
