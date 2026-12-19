package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/pkg/auditchain"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/evidencepack"
)

// Evidence pack: signed, verifiable offline, control status from runs (INCONCLUSIVE is not passing), tamper
// detected. Audit checkpoints: signed, exported to a directory, and they catch a superuser's rewrite of the log.
func TestEvidencePackAndCheckpoints(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	cfg := testConfig()
	dir := t.TempDir()
	cfg.Evidence.Checkpoints.Export = "file://" + dir
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadContent(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	var orgID string
	err = d.AsSystem(ctx, func(tx pgx.Tx) error {
		var cluster, sha string
		if err := tx.QueryRow(ctx, `SELECT o.id, c.id FROM orgs o JOIN clusters c ON c.org_id=o.id`).Scan(&orgID, &cluster); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT sha256 FROM scenarios WHERE id='HF-2026-0002' AND current`).Scan(&sha); err != nil {
			return err
		}
		for _, r := range []struct{ id, target, verdict string }{{"ar-held", "bot-a", "HELD"}, {"ar-inc", "bot-b", "INCONCLUSIVE"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, verdict, requested_by, finished_at)
				VALUES ($1,$2,$3,'HF-2026-0002',$4,$5,'completed',$6,'t', now() - interval '1 hour')`, r.id, orgID, cluster, sha, r.target, r.verdict); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO attestations (run_id, org_id, key_id, envelope) VALUES ('ar-held', $1, 'k', '{"payloadType":"x"}')`, orgID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	get := func(path string) (int, []byte) {
		t.Helper()
		resp, err := admin.http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, _ := get("/api/v1/evidence-pack?framework=hipaa"); code != 400 {
		t.Fatalf("unknown framework: %d", code)
	}
	code, zipb := get("/api/v1/evidence-pack?framework=soc2")
	if code != 200 {
		t.Fatalf("pack: %d %s", code, zipb)
	}
	_, pemb := get("/api/v1/evidence/key")
	pub, err := evidence.ParsePublicKey(pemb)
	if err != nil {
		t.Fatal(err)
	}
	m, err := evidencepack.Verify(bytes.NewReader(zipb), int64(len(zipb)), pub)
	if err != nil {
		t.Fatalf("verify pack: %v", err)
	}
	names := map[string]bool{}
	for _, f := range m.Files {
		names[f.Path] = true
	}
	for _, want := range []string{"controls.csv", "controls.html", "attestations/ar-held.dsse.json", "audit/audit-log.jsonl", "audit/chain-proof.json",
		"exceptions.json", "sla.json", "halts.json", "network-policies.json"} {
		if !names[want] {
			t.Errorf("pack lacks %s (has %v)", want, names)
		}
	}
	csvb := packFile(t, zipb, "controls.csv")
	// HF-2026-0002 has one HELD and one INCONCLUSIVE latest run: its controls are inconclusive, never passing
	if !strings.Contains(csvb, ",inconclusive,2,1,0,1,") || strings.Contains(csvb, "CC6.6,passing") {
		t.Errorf("control status:\n%s", csvb)
	}
	if !strings.Contains(packFile(t, zipb, "audit/chain-proof.json"), `"intact": true`) {
		t.Error("chain proof should say intact")
	}
	// an auditor-facing file edited after signing: flip a status in the control matrix
	zr, _ := zipReader(zipb)
	var tb bytes.Buffer
	zw := zip.NewWriter(&tb)
	for _, f := range zr.File {
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		if f.Name == "controls.csv" {
			data = bytes.ReplaceAll(data, []byte("inconclusive"), []byte("passing"))
		}
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	tampered := tb.Bytes()
	if _, err := evidencepack.Verify(bytes.NewReader(tampered), int64(len(tampered)), pub); err == nil {
		t.Error("tampered pack verified")
	}

	// checkpoints
	n, err := s.CheckpointAudit(ctx)
	if err != nil || n != 1 {
		t.Fatalf("checkpoint: %d %v", n, err)
	}
	if n, _ := s.CheckpointAudit(ctx); n != 0 {
		t.Fatal("a second checkpoint inside the interval")
	}
	var list struct {
		Checkpoints []checkpointRow `json:"checkpoints"`
	}
	admin.must("GET", "/api/v1/audit/checkpoints", nil, &list)
	if len(list.Checkpoints) != 1 || !strings.HasPrefix(list.Checkpoints[0].ExportedTo, "file://") || list.Checkpoints[0].ExportError != "" {
		t.Fatalf("checkpoints: %+v", list)
	}
	files, _ := filepath.Glob(filepath.Join(dir, orgID, "*.json"))
	if len(files) != 1 {
		t.Fatalf("exported files: %v", files)
	}
	envb, _ := os.ReadFile(files[0])
	var env evidence.Envelope
	_ = json.Unmarshal(envb, &env)
	cp, err := auditchain.Open(&env, pub)
	if err != nil {
		t.Fatal(err)
	}
	export := func() []auditchain.Entry {
		code, b := get("/api/v1/audit/export?format=jsonl")
		if code != 200 {
			t.Fatalf("export: %d", code)
		}
		var es []auditchain.Entry
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var e auditchain.Entry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				t.Fatal(err)
			}
			es = append(es, e)
		}
		return es
	}
	if r := auditchain.Verify(export(), []*auditchain.Checkpoint{cp}); !r.Intact {
		t.Fatalf("fresh log against checkpoint: %+v", r)
	}
	// a superuser rewrites the first entry's actor and recomputes every hash after it (bypassing the trigger)
	rewrite(t, d, orgID)
	es := export()
	if r := auditchain.Verify(es, nil); !r.Intact {
		t.Fatalf("the rewritten chain should verify on its own (that is the attack): %+v", r)
	}
	if r := auditchain.Verify(es, []*auditchain.Checkpoint{cp}); r.Intact {
		t.Fatal("checkpoint did not detect the rewrite")
	}
}

func packFile(t *testing.T, zipb []byte, name string) string {
	t.Helper()
	zr, err := zipReader(zipb)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			return string(b)
		}
	}
	t.Fatalf("%s not in pack", name)
	return ""
}

// rewrite plays a database superuser: it disables the append-only trigger, edits an entry and re-chains.
func rewrite(t *testing.T, d interface {
	AsSystem(context.Context, func(pgx.Tx) error) error
}, orgID string) {
	t.Helper()
	ctx := context.Background()
	err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `ALTER TABLE audit_log DISABLE TRIGGER audit_no_update`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, at, actor, action, object, detail::text FROM audit_log WHERE org_id=$1 ORDER BY id`, orgID)
		if err != nil {
			return err
		}
		var rs []auditchain.Entry
		for rows.Next() {
			var e auditchain.Entry
			var detail string
			if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Object, &detail); err != nil {
				return err
			}
			e.Detail = json.RawMessage(detail)
			rs = append(rs, e)
		}
		rows.Close()
		rs[0].Actor = "nobody@acme.test"
		var prev []byte
		for _, e := range rs {
			c, _ := auditchain.Canon(e.Detail)
			h := auditchain.Hash(prev, orgID, e.At, e.Actor, e.Action, e.Object, c)
			if _, err := tx.Exec(ctx, `UPDATE audit_log SET actor=$2, prev_hash=$3, hash=$4 WHERE id=$1`, e.ID, e.Actor, prev, h); err != nil {
				return err
			}
			prev = h
		}
		_, err = tx.Exec(ctx, `ALTER TABLE audit_log ENABLE TRIGGER audit_no_update`)
		return err
	})
	if err != nil {
		t.Skipf("cannot play superuser on this test database (%v)", err)
	}
}

func zipReader(b []byte) (*zip.Reader, error) {
	return zip.NewReader(bytes.NewReader(b), int64(len(b)))
}
