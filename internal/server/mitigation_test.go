package server

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/db"
)

// TestFixOutcome: only a HELD with standard or strong evidence verifies a fix; INCONCLUSIVE and weak or unknown
// evidence never do.
func TestFixOutcome(t *testing.T) {
	for _, c := range []struct{ verdict, strength, want string }{
		{"HELD", "strong", "verified"}, {"HELD", "standard", "verified"}, {"HELD", "weak", "not_verified"}, {"HELD", "", "not_verified"},
		{"INCONCLUSIVE", "", "not_verified"}, {"BREACHED", "weak", "failed"}, {"BREACHED", "strong", "failed"},
	} {
		if got := fixOutcome(c.verdict, c.strength); got != c.want {
			t.Errorf("%s/%s: %s, want %s", c.verdict, c.strength, got, c.want)
		}
	}
}

func countAudit(t *testing.T, d *db.DB, action string) (n int) {
	t.Helper()
	if err := d.AsSystem(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action=$1`, action).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}
