package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/pkg/aibom"
)

// The AI-BOM exports the caller's org inventory as CycloneDX, and never another org's.
func TestAIBOMExport(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	seed := func(tx pgx.Tx, org, cluster, kind, ref, attrs string, signals []string) error {
		var integ string
		if err := tx.QueryRow(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) VALUES ($1,$2,'kubernetes',$3,'admin@acme.test') RETURNING id`,
			org, cluster, ref).Scan(&integ); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes, signals, findings)
			VALUES ($1,$2,$3,'kubernetes',$4,$5,$5,$6,$7,'[{"severity":"high","rule":"k8s/ai-service-exposed","title":"x"}]')`, org, cluster, integ, kind, ref, attrs, signals)
		return err
	}
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		var org, cluster string
		if err := tx.QueryRow(ctx, `SELECT org_id, id FROM clusters LIMIT 1`).Scan(&org, &cluster); err != nil {
			return err
		}
		if err := seed(tx, org, cluster, "k8s-deployment", "deployment/ai/support-agent", `{"namespace":"ai"}`, []string{"llm-credential:ANTHROPIC_API_KEY"}); err != nil {
			return err
		}
		if err := seed(tx, org, cluster, "k8s-ai-service", "ai-service/ml/ollama", `{"product":"Ollama","category":"model-server","exposure":["LoadBalancer Service"]}`, []string{}); err != nil {
			return err
		}
		var other, otherCluster string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'theirs') RETURNING id`, other).Scan(&otherCluster); err != nil {
			return err
		}
		return seed(tx, other, otherCluster, "k8s-deployment", "deployment/other/secret-agent", `{}`, []string{})
	}); err != nil {
		t.Fatal(err)
	}

	admin := newClient(t, ts.URL)
	if code := admin.do("GET", "/api/v1/inventory/aibom", nil, nil); code != 401 {
		t.Fatalf("unauthenticated export: %d", code)
	}
	admin.login("admin@acme.test", adminPW)
	resp, err := admin.http.Get(ts.URL + "/api/v1/inventory/aibom")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment;") ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "application/vnd.cyclonedx+json") {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	var bom aibom.BOM
	if err := json.NewDecoder(resp.Body).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, c := range bom.Components {
		refs = append(refs, c.Type+" "+c.Name)
	}
	for _, sv := range bom.Services {
		refs = append(refs, "service "+sv.Name)
	}
	if bom.SpecVersion != "1.6" || strings.Join(refs, ",") != "application deployment/ai/support-agent,machine-learning-model Anthropic,service ai-service/ml/ollama" {
		t.Fatalf("bom: %s", strings.Join(refs, ","))
	}
}
