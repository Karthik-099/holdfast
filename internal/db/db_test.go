package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// Needs PostgreSQL: HOLDFAST_TEST_DATABASE_URL=postgres://hf_app:hf_app@127.0.0.1:55432/holdfast_test
func TestPending(t *testing.T) {
	url := os.Getenv("HOLDFAST_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("HOLDFAST_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	admin, err := Open(ctx, url, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	d, err := Open(ctx, url+sep+"search_path="+schema, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	names, _ := fs.Glob(migrations, "migrations/*.sql")
	p, err := d.Pending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != len(names) || p[0].Name != "migrations/0001_init.sql" || len(p[0].Checksum) != 64 {
		t.Fatalf("fresh schema: got %d pending (%v), want %d", len(p), p, len(names))
	}
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if p, err = d.Pending(ctx); err != nil || len(p) != 0 {
		t.Fatalf("after migrate: %v %v", p, err)
	}
	if _, err := d.Pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version=$1`, names[len(names)-1]); err != nil {
		t.Fatal(err)
	}
	if p, err = d.Pending(ctx); err != nil || len(p) != 1 || p[0].Name != names[len(names)-1] {
		t.Fatalf("one removed: %v %v", p, err)
	}
}
