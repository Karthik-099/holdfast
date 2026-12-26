// Package db owns the PostgreSQL pool, migrations and tenant-scoped transactions.
package db

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

type DB struct{ Pool *pgxpool.Pool }

func Open(ctx context.Context, url string, maxConns int) (*DB, error) {
	pc, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database url: %w", err)
	}
	if maxConns > 0 {
		pc.MaxConns = int32(min(maxConns, math.MaxInt32)) //nolint:gosec // G115: clamped on the left
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	return &DB{pool}, nil
}

func (d *DB) Close() { d.Pool.Close() }

// Migrate applies pending migrations. An advisory lock makes concurrent replica start-ups safe.
func (d *DB) Migrate(ctx context.Context) error {
	conn, err := d.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(727001)`); err != nil {
		return err
	}
	defer func() { _, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock(727001)`) }() // released with the session anyway
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	sort.Strings(names)
	for _, n := range names {
		var done bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version=$1)`, n).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sql, _ := migrations.ReadFile(n)
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, n)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", n, err)
		}
	}
	return nil
}

// Migration is an embedded migration file; Checksum is the hex SHA-256 of its SQL.
type Migration struct{ Name, Checksum string }

// Pending lists migrations Migrate would apply, in order, without changing anything.
func (d *DB) Pending(ctx context.Context) ([]Migration, error) {
	applied := map[string]bool{}
	var exists bool
	if err := d.Pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		rows, err := d.Pool.Query(ctx, `SELECT version FROM schema_migrations`)
		if err != nil {
			return nil, err
		}
		vs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			applied[v] = true
		}
	}
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	sort.Strings(names)
	var out []Migration
	for _, n := range names {
		if applied[n] {
			continue
		}
		sql, _ := migrations.ReadFile(n)
		sum := sha256.Sum256(sql)
		out = append(out, Migration{Name: n, Checksum: hex.EncodeToString(sum[:])})
	}
	return out, nil
}

// InOrg runs fn in a transaction where row-level security limits every query to orgID, and to the team scope
// carried by ctx (WithTeamScope), if any.
func (d *DB) InOrg(ctx context.Context, orgID string, fn func(pgx.Tx) error) error {
	sc, _ := ctx.Value(teamScopeKey{}).(TeamScope)
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.org_id', $1, true), set_config('app.team_mode', $2, true),
			set_config('app.teams', $3, true), set_config('app.default_team', $4, true)`, orgID, sc.Mode, sc.teams(), sc.Default); err != nil {
			return err
		}
		return fn(tx)
	})
}

// TeamScope narrows what a request sees to teams (see migration 0017). The zero value is unrestricted.
type TeamScope struct {
	Mode    string   // "" | "scoped" | "bound"
	Teams   []string // team ids in scope
	Default string   // team id new team-owned rows get when the statement names none
}

func (t TeamScope) teams() string {
	if t.Mode == "" {
		return ""
	}
	return "{" + strings.Join(t.Teams, ",") + "}" // ids come from the database (uuid), never from the client
}

type teamScopeKey struct{}

func WithTeamScope(ctx context.Context, t TeamScope) context.Context {
	return context.WithValue(ctx, teamScopeKey{}, t)
}

// TeamScopeOf returns the team scope WithTeamScope put on ctx; the zero value means the whole org.
func TeamScopeOf(ctx context.Context) TeamScope {
	t, _ := ctx.Value(teamScopeKey{}).(TeamScope)
	return t
}

// AsSystem runs fn across tenants. Use only for login lookup, runner auth, scheduling and delivery.
func (d *DB) AsSystem(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.system', 'on', true)`); err != nil {
			return err
		}
		return fn(tx)
	})
}
