package server

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/db"
	"github.com/Karthik-099/holdfast/pkg/paths"
)

// Concurrent imports cannot together exceed the per-org cap: each one checks the count under an org lock.
func TestImportCapConcurrent(t *testing.T) {
	e := killswitchServer(t)
	ctx := context.Background()
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO imported_paths (org_id, source, external_id, path, imported_by)
			SELECT c.org_id, 'seed', g::text, '{}', 't' FROM clusters c, generate_series(1, $2) g WHERE c.id::text = $1`, e.cluster, maxImportedPaths-paths.MaxImportPaths)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	doc := func(src string) paths.ExternalDoc {
		d := paths.ExternalDoc{Version: paths.ExternalVersion, Source: src}
		for i := range paths.MaxImportPaths {
			d.Paths = append(d.Paths, paths.ExternalPath{ID: fmt.Sprint(i), Nodes: []paths.ExternalNode{{ID: "a", Name: "a"}, {ID: "b", Name: "b"}},
				Edges: []paths.ExternalEdge{{From: "a", To: "b"}}})
		}
		return d
	}
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Go(func() { codes[i] = e.admin.do("POST", "/api/v1/paths/import", doc(fmt.Sprint("tool", i)), nil) })
	}
	wg.Wait()
	var n int
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM imported_paths`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	if n > maxImportedPaths {
		t.Fatalf("%d imported paths after concurrent imports %v", n, codes)
	}
}

// A path check (and its hop proof) follows its integration's cluster: another team's scope does not see it.
func TestPathChecksTeamScoped(t *testing.T) {
	e := killswitchServer(t)
	ctx := context.Background()
	var org, mine, other string
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		for _, x := range []struct {
			name string
			id   *string
		}{{"red", &mine}, {"blue", &other}} {
			if err := tx.QueryRow(ctx, `INSERT INTO teams (org_id, name) VALUES ($1,$2) RETURNING id::text`, org, x.name).Scan(x.id); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `WITH c AS (UPDATE clusters SET team_id = $2 WHERE id::text = $1 RETURNING org_id, id),
			i AS (INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) SELECT org_id, id, 'kubernetes', 'k8s', 't' FROM c RETURNING org_id, id)
			INSERT INTO path_checks (org_id, check_key, integration_id, provider, identity, action, technique_id, edge, requested_by)
			SELECT org_id, 'k', id, 'kubernetes', 'system:serviceaccount:a:b', 'get secrets', 't', 'e', 't' FROM i`, e.cluster, mine)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	count := func(team string) (n int) {
		c := db.WithTeamScope(ctx, db.TeamScope{Mode: "bound", Teams: []string{team}, Default: team})
		if err := e.s.DB.InOrg(c, org, func(tx pgx.Tx) error { return tx.QueryRow(c, `SELECT count(*) FROM path_checks`).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if mineN, otherN := count(mine), count(other); mineN != 1 || otherN != 0 {
		t.Fatalf("path checks visible: own team %d, other team %d", mineN, otherN)
	}
}
