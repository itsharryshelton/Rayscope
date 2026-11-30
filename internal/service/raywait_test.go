package service

import (
	"context"
	"testing"
	"time"

	"github.com/itsharryshelton/rayscope/internal/store"
)

// While waiting for analytics, the audit log is read once for the returned
// attempt, not on every retry, and only the final history entry is kept.
func TestCFRayWaitReadsAuditLogOnce(t *testing.T) {
	old := RayRetryEvery
	RayRetryEvery = 20 * time.Millisecond
	defer func() { RayRetryEvery = old }()

	cases := []struct {
		name      string
		ray       string
		wait      time.Duration
		retries   bool // more than one analytics query expected
		outcome   string
		wantAudit int
	}{
		{"found first time", "1111222233334444", time.Second, false, "", 1},
		{"not found after retries", "0000222233334444", 150 * time.Millisecond, true, "not_found", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, c, log := fakeService(t, store.Customer{CFProfile: "acme", AccountID: svcAcct})
			run, err := svc.CFRayWaitWith(context.Background(), c.ID, RayOptions{RayID: tc.ray, Zone: "example.com"}, tc.wait)
			if err != nil {
				t.Fatal(err)
			}
			if tc.outcome != "" && run.Result.Verdict.Outcome != tc.outcome {
				t.Errorf("outcome = %q, want %q", run.Result.Verdict.Outcome, tc.outcome)
			}
			if n := countCalls(t, log, "accounts logs audit list"); n != tc.wantAudit {
				t.Errorf("audit log read %d times, want %d", n, tc.wantAudit)
			}
			if n := countCalls(t, log, "sql query"); tc.retries && n < 2 {
				t.Errorf("analytics queried %d times, want retries", n)
			}
			if run.Result.Changes == nil {
				t.Error("final result has no audit-log changes")
			}
			entries, err := svc.Store.List(store.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			rays := 0
			for _, e := range entries {
				if e.Kind == "ray" {
					rays++
					if e.ID != run.HistoryID {
						t.Errorf("kept entry %s, returned %s", e.ID, run.HistoryID)
					}
				}
			}
			if rays != 1 {
				t.Errorf("%d ray history entries, want 1", rays)
			}
		})
	}
}
