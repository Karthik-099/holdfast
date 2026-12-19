package server

import (
	"context"
	"crypto/ecdsa"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runner"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// TestRunnerReenroll: a level 2 halt revokes a real runner; after the resume an admin mints a token, the runner
// picks it up from its token file by itself, re-enrols with a new key and its next attestation verifies with the
// key published in GET /clusters.
func TestRunnerReenroll(t *testing.T) {
	e := killswitchServer(t)
	admin, admin2 := e.admin, e.admin2
	clusterKey := func() (Cluster, *ecdsa.PublicKey) {
		t.Helper()
		var cl []Cluster
		admin.must("GET", "/api/v1/clusters", nil, &cl)
		if len(cl) != 1 || cl[0].PublicKey == nil {
			t.Fatalf("clusters: %+v", cl)
		}
		k, err := evidence.ParsePublicKey([]byte(*cl[0].PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		return cl[0], k
	}
	verify := func(runID string, key *ecdsa.PublicKey) {
		t.Helper()
		if r := admin.waitRun(runID); r.Status != "completed" {
			t.Fatalf("run %s: %s", runID, r.Status)
		}
		var env evidence.Envelope
		admin.must("GET", "/api/v1/runs/"+runID+"/attestation", nil, &env)
		if _, err := evidence.Verify(&env, key); err != nil {
			t.Fatalf("attestation of %s: %v", runID, err)
		}
	}

	// a real runner, enrolled with a minted token, with a token file for re-enrolment
	var first EnrollToken
	admin.must("POST", "/api/v1/clusters/"+e.cluster+"/reenroll", map[string]any{}, &first)
	if first.EnrollToken == "" || time.Until(first.ExpiresAt) < 23*time.Hour || time.Until(first.ExpiresAt) > 25*time.Hour {
		t.Fatalf("token: %+v", first)
	}
	state := t.TempDir()
	tokenFile := filepath.Join(t.TempDir(), "token")
	cfg := runnerConfig(e.ts.URL, first.EnrollToken, state)
	cfg.EnrollTokenFile = tokenFile
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rn, err := runner.New(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)
	before, oldKey := clusterKey()
	oldRun := e.approvedRun(t)
	verify(oldRun, oldKey)

	// level 2 halt revokes it; nothing can be minted while the halt is active
	var h Halt
	admin.must("POST", "/api/v1/halts", map[string]any{"scope_kind": "cluster", "scope_id": e.cluster, "level": 2, "reason": "runner host compromised"}, &h)
	if code := admin.do("POST", "/api/v1/clusters/"+e.cluster+"/reenroll", map[string]any{}, nil); code != 409 {
		t.Fatalf("re-enrol during the halt: %d", code)
	}
	if code := admin.do("POST", "/api/v1/halts/"+h.ID+"/reenroll", map[string]any{}, nil); code != 409 {
		t.Fatalf("halt re-enrol during the halt: %d", code)
	}
	admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{}, nil)
	admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, &h)
	if string(h.RevokedClusters) == "[]" {
		t.Fatalf("halt lists no revoked cluster: %s", h.RevokedClusters)
	}
	if c, _ := clusterKey(); !c.NeedsReenroll {
		t.Fatalf("cluster not flagged after the resume: %+v", c)
	}

	// without a NEW token the runner stays revoked: its original token is spent
	e.runner(t, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: first.EnrollToken, PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test"}, nil, 401)
	time.Sleep(5500 * time.Millisecond) // longer than the runner's token-file poll
	if c, _ := clusterKey(); !c.NeedsReenroll || c.KeyID != before.KeyID {
		t.Fatalf("runner came back without a new token: %+v", c)
	}

	// Admin and step-up: an operator cannot, an API token without step-up cannot
	admin.must("POST", "/api/v1/users", map[string]any{"email": "op@acme.test", "name": "Op", "password": adminPW, "role": "operator"}, nil)
	op := newClient(t, e.ts.URL)
	op.login("op@acme.test", adminPW)
	if code := op.do("POST", "/api/v1/halts/"+h.ID+"/reenroll", map[string]any{}, nil); code != 403 {
		t.Fatalf("operator re-enrol: %d", code)
	}
	var api struct{ Token string }
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "cli", "days": 1}, &api)
	cli := newClient(t, e.ts.URL)
	cli.http.Transport = bearerTransport(api.Token)
	if code := cli.do("POST", "/api/v1/halts/"+h.ID+"/reenroll", map[string]any{}, nil); code != 403 {
		t.Fatalf("re-enrol without step-up: %d", code)
	}
	if code := cli.do("POST", "/api/v1/clusters/"+e.cluster+"/reenroll", map[string]any{}, nil); code != 403 {
		t.Fatalf("cluster re-enrol without step-up: %d", code)
	}

	// one click: a token per revoked cluster; writing it to the token file is all the runner needs
	var re struct {
		Tokens  []EnrollToken `json:"tokens"`
		Skipped []any         `json:"skipped"`
	}
	cli.must("POST", "/api/v1/halts/"+h.ID+"/reenroll", map[string]any{"step_up": map[string]string{"password": adminPW}}, &re)
	if len(re.Tokens) != 1 || re.Tokens[0].ClusterID != e.cluster || len(re.Skipped) != 0 {
		t.Fatalf("halt re-enrol: %+v", re)
	}
	if err := os.WriteFile(tokenFile, []byte(re.Tokens[0].EnrollToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var after Cluster
	var newKey *ecdsa.PublicKey
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if after, newKey = clusterKey(); !after.NeedsReenroll {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("runner did not re-enrol from its token file")
		}
	}
	if after.KeyID == before.KeyID || after.EnrollTokenExpiresAt != nil {
		t.Fatalf("re-enrolled without a new key: %+v", after)
	}
	prev, err := evidence.LoadPublicKey(filepath.Join(state, "signing.key.prev.pub"))
	if err != nil || evidence.KeyID(prev) != before.KeyID {
		t.Fatalf("signing.key.prev: %v", err)
	}

	// the token is spent; the new run's attestation verifies with the newly published key, the old one with .prev
	e.runner(t, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: re.Tokens[0].EnrollToken, PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test"}, nil, 401)
	verify(e.approvedRun(t), newKey)
	verify(oldRun, prev)

	// a re-enrolment token expires, and is refused for another cluster
	var exp EnrollToken
	admin.must("POST", "/api/v1/clusters/"+e.cluster+"/reenroll", map[string]any{}, &exp)
	e.runner(t, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: exp.EnrollToken, PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test",
		ClusterID: "00000000-0000-0000-0000-000000000000"}, nil, 401)
	e.sql(t, `UPDATE clusters SET enroll_token_expires_at = now() - interval '1 second' WHERE id::text=$1`, e.cluster)
	e.runner(t, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: exp.EnrollToken, PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test"}, nil, 401)
}

// TestReenrollMintRacesHalt: a token minted while a level 2 halt is being created (not yet committed) must not
// survive the halt. The cluster is already revoked, so the halt's own UPDATE does not touch its row.
func TestReenrollMintRacesHalt(t *testing.T) {
	e := killswitchServer(t)
	var h Halt
	e.admin.must("POST", "/api/v1/halts", map[string]any{"scope_kind": "cluster", "scope_id": e.cluster, "level": 2, "reason": "first"}, &h)
	e.admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{}, nil)
	e.admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, nil)
	var org string
	if err := e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org)
	}); err != nil {
		t.Fatal(err)
	}
	created, release, haltDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		haltDone <- e.s.DB.InOrg(context.Background(), org, func(tx pgx.Tx) error {
			if _, err := e.s.createHalt(context.Background(), tx, org, &haltIn{ScopeKind: "org", Level: 2, Reason: "second"}, "admin@acme.test", "console"); err != nil {
				return err
			}
			close(created)
			<-release
			return nil
		})
	}()
	select {
	case <-created:
	case err := <-haltDone:
		t.Fatal(err)
	}
	minted := make(chan int, 1)
	go func() { minted <- e.admin.do("POST", "/api/v1/clusters/"+e.cluster+"/reenroll", map[string]any{}, nil) }()
	time.Sleep(500 * time.Millisecond) // the mint either finished (the race) or waits on the halt's row lock
	close(release)
	if err := <-haltDone; err != nil {
		t.Fatal(err)
	}
	if code := <-minted; code != 409 {
		t.Fatalf("mint during an uncommitted level 2 halt: %d, want 409", code)
	}
	// nor does an org-wide level 2 halt admit a runner through a newly added cluster
	if code := e.admin.do("POST", "/api/v1/clusters", map[string]any{"name": "fresh"}, nil); code != 409 {
		t.Fatalf("add cluster during an org level 2 halt: %d, want 409", code)
	}
}
