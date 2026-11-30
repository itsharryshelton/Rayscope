package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/itsharryshelton/rayscope/internal/store"
)

// TestImportHARStoresNoSecrets imports the secrets fixture and reads the
// history file back from disk: no secret value may be in the stored entry.
func TestImportHARStoresNoSecrets(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Store: st, Source: "cli"}
	data, err := os.ReadFile(filepath.Join("..", "har", "testdata", "secrets.har"))
	if err != nil {
		t.Fatal(err)
	}
	run, err := svc.ImportHAR(data, "secrets.har")
	if err != nil {
		t.Fatal(err)
	}
	if run.HistoryID == "" {
		t.Fatal("no history id")
	}
	raw, err := os.ReadFile(filepath.Join(st.Dir, "history", run.HistoryID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(raw), "SECRET"); i >= 0 {
		t.Fatalf("secret stored in history: …%s…", raw[max(0, i-60):min(len(raw), i+30)])
	}
	e, err := st.Get(run.HistoryID)
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != "har" || e.Status != "bad" || e.Target != "www.example.com" || e.Title != "HAR secrets.har" {
		t.Errorf("entry meta %+v", e.Meta())
	}
	for _, want := range []string{"5 requests", "1 blocked (1 challenged)", "1 origin 52x", "1 slow", "3 Ray IDs"} {
		if !strings.Contains(e.Summary, want) {
			t.Errorf("summary %q lacks %q", e.Summary, want)
		}
	}
	if _, err := svc.ImportHAR([]byte("{}"), "x.har"); err == nil {
		t.Error("expected an error for a non-HAR")
	}
}
