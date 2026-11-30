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
	"strconv"
	"strings"
	"time"
)

// Previous Cloudflare pulls. When a pull replaces customers/<id>.cf.json, the
// snapshot it replaces is first copied to customers/<id>.cfhist/<UTC time it
// was saved>.json, and only the newest CustomerDataKeep copies are kept. The
// pull diff compares the new snapshot with the newest of these.

// CustomerDataKeep is how many previous snapshots are kept per customer.
const CustomerDataKeep = 5

// DataVersion is one archived snapshot.
type DataVersion struct {
	Name    string    `json:"name"`    // file name, e.g. 20261105T090000Z.json
	SavedAt time.Time `json:"savedAt"` // when that snapshot was saved
	Size    int64     `json:"size"`
}

var versionName = regexp.MustCompile(`^\d{8}T\d{6}Z(-\d{1,3})?\.json$`)

const versionLayout = "20060102T150405Z"

func (s *Store) customerHistDir(id string) (string, error) {
	return s.customerPath(id, ".cfhist")
}

// ArchiveCustomerData copies the customer's current snapshot (if there is
// one) into its history before a new pull replaces it, then trims the history
// to CustomerDataKeep entries.
func (s *Store) ArchiveCustomerData(id string) error {
	cur, err := s.customerPath(id, ".cf.json")
	if err != nil {
		return err
	}
	b, err := os.ReadFile(cur)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	st, err := os.Stat(cur)
	if err != nil {
		return err
	}
	dir, err := s.customerHistDir(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	base := st.ModTime().UTC().Format(versionLayout)
	name := base + ".json"
	for i := 1; i < 1000; i++ {
		if _, err := os.Stat(filepath.Join(dir, name)); errors.Is(err, os.ErrNotExist) {
			break
		}
		name = fmt.Sprintf("%s-%d.json", base, i)
	}
	rb := make([]byte, 6)
	_, _ = rand.Read(rb)
	tmp := filepath.Join(dir, "."+name+".tmp-"+hex.EncodeToString(rb))
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	vs, err := s.CustomerDataVersions(id)
	if err != nil {
		return err
	}
	for _, v := range vs[min(len(vs), CustomerDataKeep):] {
		_ = os.Remove(filepath.Join(dir, v.Name))
	}
	return nil
}

// CustomerDataVersions lists the customer's archived snapshots, newest first.
func (s *Store) CustomerDataVersions(id string) ([]DataVersion, error) {
	dir, err := s.customerHistDir(id)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []DataVersion{}, nil
		}
		return nil, err
	}
	out := []DataVersion{}
	for _, e := range ents {
		if e.IsDir() || !versionName.MatchString(e.Name()) {
			continue
		}
		v := DataVersion{Name: e.Name()}
		stamp, _, _ := strings.Cut(strings.TrimSuffix(e.Name(), ".json"), "-")
		if t, err := time.Parse(versionLayout, stamp); err == nil {
			v.SavedAt = t
		}
		if info, err := e.Info(); err == nil {
			v.Size = info.Size()
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].SavedAt.Equal(out[j].SavedAt) {
			return out[i].SavedAt.After(out[j].SavedAt)
		}
		return versionSeq(out[i].Name) > versionSeq(out[j].Name)
	})
	return out, nil
}

// versionSeq is the collision suffix of a version name (…Z-2.json → 2).
func versionSeq(name string) int {
	_, n, ok := strings.Cut(strings.TrimSuffix(name, ".json"), "-")
	if !ok {
		return 0
	}
	v, _ := strconv.Atoi(n)
	return v
}

// LoadCustomerDataVersion reads an archived snapshot into out; name "" means
// the newest. It returns false (and no error) when there is none.
func (s *Store) LoadCustomerDataVersion(id, name string, out any) (bool, error) {
	if name == "" {
		vs, err := s.CustomerDataVersions(id)
		if err != nil || len(vs) == 0 {
			return false, err
		}
		name = vs[0].Name
	}
	if !versionName.MatchString(name) {
		return false, fmt.Errorf("invalid snapshot version %q", name)
	}
	dir, err := s.customerHistDir(id)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("snapshot version %s not found", name)
		}
		return false, err
	}
	return true, json.Unmarshal(b, out)
}
