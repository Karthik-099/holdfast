package server

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
)

// idEnv is a bootstrapped org (Acme, admin@acme.test, cluster "local", content loaded) behind a test server.
type idEnv struct {
	s     *Server
	ts    *httptest.Server
	admin *client
	org   string
	clus  string
}

func identityServer(t *testing.T, tweak func(*config.Server)) *idEnv {
	d := testDB(t)
	ctx := context.Background()
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	if tweak != nil {
		tweak(cfg)
	}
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
	t.Cleanup(ts.Close)
	cfg.HTTP.PublicURL = ts.URL
	e := &idEnv{s: s, ts: ts, admin: newClient(t, ts.URL)}
	e.admin.login("admin@acme.test", adminPW)
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT o.id::text, c.id::text FROM orgs o JOIN clusters c ON c.org_id=o.id`).Scan(&e.org, &e.clus)
	})
	return e
}

func (e *idEnv) sys(t *testing.T, fn func(pgx.Tx) error) {
	t.Helper()
	if err := e.s.DB.AsSystem(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}

func (e *idEnv) user(t *testing.T, email, role string) (string, *client) {
	t.Helper()
	var u struct{ ID string }
	e.admin.must("POST", "/api/v1/users", map[string]any{"email": email, "name": email, "password": adminPW, "role": role}, &u)
	c := newClient(t, e.ts.URL)
	c.login(email, adminPW)
	return u.ID, c
}

func (e *idEnv) bearer(t *testing.T, tok string) *client {
	c := newClient(t, e.ts.URL)
	c.http.Transport = bearerTransport(tok)
	return c
}

func (e *idEnv) team(t *testing.T, name string) string {
	t.Helper()
	var out struct{ ID string }
	e.admin.must("POST", "/api/v1/teams", map[string]string{"name": name}, &out)
	return out.ID
}

func (e *idEnv) agent(t *testing.T, name, team string) string {
	t.Helper()
	var id string
	var tm *string
	if team != "" {
		tm = &team
	}
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by, team_id) VALUES ($1,$2,$3,'http','test',$4) RETURNING id::text`,
			e.org, e.clus, name, tm).Scan(&id)
	})
	return id
}

func (e *idEnv) pendingRun(t *testing.T, id, agent string) {
	t.Helper()
	var ag *string
	if agent != "" {
		ag = &agent
	}
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, agent_id)
			SELECT $1, $2, $3, id, sha256, 'sim/agent', 'awaiting_approval', 'someone@acme.test', $4 FROM scenarios WHERE current LIMIT 1`, id, e.org, e.clus, ag)
		return err
	})
}

func names(t *testing.T, c *client, path string) string {
	t.Helper()
	var rows []struct{ Name string }
	c.must("GET", path, nil, &rows)
	var out []string
	for _, r := range rows {
		out = append(out, r.Name)
	}
	return strings.Join(out, ",")
}

// Team visibility and team-scoped roles are enforced by row-level security, not only by handlers.
func TestTeamIsolation(t *testing.T) {
	e := identityServer(t, nil)
	pay, risk := e.team(t, "payments"), e.team(t, "risk")
	a1, a2 := e.agent(t, "pay-bot", pay), e.agent(t, "risk-bot", risk)
	e.agent(t, "shared-bot", "")

	scopedID, scoped := e.user(t, "scoped@acme.test", "operator")
	e.admin.must("PUT", "/api/v1/teams/"+pay+"/members/"+scopedID, map[string]string{"role": "viewer"}, nil)
	e.admin.must("PUT", "/api/v1/users/"+scopedID+"/access", map[string]bool{"team_scoped": true}, nil)
	_, plain := e.user(t, "plain@acme.test", "viewer")

	if got := names(t, scoped, "/api/v1/agents"); got != "pay-bot,shared-bot" {
		t.Fatalf("team-scoped user sees %q", got)
	}
	if got := names(t, plain, "/api/v1/agents"); got != "pay-bot,risk-bot,shared-bot" {
		t.Fatalf("org-wide user sees %q", got)
	}
	if got := names(t, e.admin, "/api/v1/agents"); got != "pay-bot,risk-bot,shared-bot" {
		t.Fatalf("admin sees %q", got)
	}
	if code := scoped.do("GET", "/api/v1/agents/"+a2, nil, nil); code != 404 {
		t.Fatalf("other team's agent by id: %d", code)
	}
	// a signed coverage report is built from what row-level security let this user see, and says so
	var cov struct{ Org string }
	scoped.must("GET", "/api/v1/reports/coverage?framework=owasp-llm", nil, &cov)
	if !strings.Contains(cov.Org, "only teams "+pay) {
		t.Fatalf("team-scoped coverage report reads as org-wide: %q", cov.Org)
	}
	plain.must("GET", "/api/v1/reports/coverage?framework=owasp-llm", nil, &cov)
	if strings.Contains(cov.Org, "only teams") {
		t.Fatalf("org-wide user's report labelled team-only: %q", cov.Org)
	}
	if got := names(t, scoped, "/api/v1/teams"); got != "payments" {
		t.Fatalf("team-scoped user lists teams %q", got)
	}
	if code := scoped.do("GET", "/api/v1/teams/"+risk, nil, nil); code != 404 {
		t.Fatalf("other team detail: %d", code)
	}

	// runs inherit their agent's team
	e.pendingRun(t, "run-pay", a1)
	e.pendingRun(t, "run-risk", a2)
	e.pendingRun(t, "run-shared", "")
	var team *string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT team_id::text FROM runs WHERE id='run-pay'`).Scan(&team)
	})
	if team == nil || *team != pay {
		t.Fatalf("run did not inherit the agent's team: %v", team)
	}

	// approver in payments only, viewer elsewhere
	apID, ap := e.user(t, "teamapprover@acme.test", "viewer")
	e.admin.must("PUT", "/api/v1/teams/"+pay+"/members/"+apID, map[string]string{"role": "approver"}, nil)
	if code := ap.do("POST", "/api/v1/runs/run-risk/approve", nil, nil); code != 404 {
		t.Fatalf("team approver approved another team's run: %d", code)
	}
	if code := ap.do("POST", "/api/v1/runs/run-shared/approve", nil, nil); code != 404 {
		t.Fatalf("team approver approved an org-wide run: %d", code)
	}
	if code := ap.do("POST", "/api/v1/runs/run-pay/approve", nil, nil); code != 200 {
		t.Fatalf("team approver could not approve own team's run: %d", code)
	}
	if code := ap.do("POST", "/api/v1/teams", map[string]string{"name": "x"}, nil); code != 403 {
		t.Fatalf("team role leaked to an org route: %d", code)
	}
	if code := ap.do("PATCH", "/api/v1/agents/"+a2, map[string]any{"description": "x"}, nil); code == 200 {
		t.Fatal("team approver edited another team's agent")
	}
	// the header cannot pick a team you are not in
	req, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/agents", nil)
	req.Header.Set("X-Holdfast-Team", risk)
	for _, ck := range scoped.http.Jar.Cookies(req.URL) {
		req.AddCookie(ck)
	}
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Fatalf("X-Holdfast-Team for a foreign team: %d", resp.StatusCode)
	}

	// directly at the database: a bound scope cannot write another team's or an org-wide row
	ctx := db.WithTeamScope(context.Background(), db.TeamScope{Mode: "bound", Teams: []string{pay}, Default: pay})
	err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by, team_id) VALUES ($1,$2,'evil','http','t',$3)`, e.org, e.clus, risk)
		return err
	})
	if pgCode(err) != "42501" {
		t.Fatalf("cross-team insert: %v", err)
	}
	var made string
	if err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) VALUES ($1,$2,'defaulted','http','t') RETURNING team_id::text`, e.org, e.clus).Scan(&made)
	}); err != nil || made != pay {
		t.Fatalf("default team: %q %v", made, err)
	}
	if err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE agents SET description='x' WHERE name='shared-bot'`)
		if err == nil && tag.RowsAffected() != 0 {
			return fmt.Errorf("bound scope updated an org-wide row")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// a team that still owns rows cannot be deleted; moving the agent moves its runs too
	if code := e.admin.do("DELETE", "/api/v1/teams/"+risk, nil, nil); code != 409 {
		t.Fatalf("delete team with resources: %d", code)
	}
	e.admin.must("PUT", "/api/v1/teams/"+pay+"/resources/agent/"+a2, nil, nil)
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT team_id::text FROM runs WHERE id='run-risk'`).Scan(&team)
	})
	if *team != pay {
		t.Fatal("run did not follow its agent to the new team")
	}
	e.admin.must("DELETE", "/api/v1/teams/"+risk, nil, nil)
}

func TestServiceAccountsAndScopes(t *testing.T) {
	e := identityServer(t, nil)
	var sa struct{ ID string }
	if code := e.admin.do("POST", "/api/v1/service-accounts", map[string]string{"name": "ci-gate", "role": "admin"}, nil); code != 400 {
		t.Fatalf("admin service account: %d", code)
	}
	e.admin.must("POST", "/api/v1/service-accounts", map[string]string{"name": "ci-gate", "role": "operator"}, &sa)
	mint := func(body map[string]any) (string, int) {
		var out struct{ Token string }
		code := e.admin.do("POST", "/api/v1/service-accounts/"+sa.ID+"/tokens", body, &out)
		return out.Token, code
	}
	if _, code := mint(map[string]any{"name": "x", "days": 1}); code != 400 {
		t.Fatalf("service-account token without scopes: %d", code)
	}
	if _, code := mint(map[string]any{"name": "x", "days": 1, "scopes": []string{"root"}}); code != 400 {
		t.Fatalf("unknown scope: %d", code)
	}
	gate, _ := mint(map[string]any{"name": "gate", "days": 1, "scopes": []string{"gate:read"}})
	g := e.bearer(t, gate)
	if code := g.do("GET", "/api/v1/runs", nil, nil); code != 403 {
		t.Fatalf("gate:read token listed runs: %d", code)
	}
	if code := g.do("POST", "/api/v1/tokens", map[string]any{"name": "more", "days": 1}, nil); code != 403 {
		t.Fatalf("scoped token minted a token: %d", code)
	}
	if code := g.do("GET", "/api/v1/agents", nil, nil); code != 403 {
		t.Fatalf("gate:read token read agents: %d", code)
	}
	if code := g.do("GET", "/api/v1/me", nil, nil); code != 200 {
		t.Fatalf("/me: %d", code)
	}
	runs, _ := mint(map[string]any{"name": "runs", "days": 1, "scopes": []string{"runs:read"}})
	if code := e.bearer(t, runs).do("GET", "/api/v1/runs", nil, nil); code != 200 {
		t.Fatalf("runs:read: %d", code)
	}
	if code := e.bearer(t, runs).do("POST", "/api/v1/runs", map[string]any{}, nil); code != 403 {
		t.Fatalf("runs:read created a run: %d", code)
	}
	read, _ := mint(map[string]any{"name": "read", "days": 1, "scopes": []string{"read"}})
	if code := e.bearer(t, read).do("POST", "/api/v1/canaries/generate", nil, nil); code != 403 {
		t.Fatalf("read scope generated a canary: %d", code)
	}
	fenced, _ := mint(map[string]any{"name": "fenced", "days": 1, "scopes": []string{"read"}, "ip_allow": []string{"10.0.0.0/8"}})
	if code := e.bearer(t, fenced).do("GET", "/api/v1/runs", nil, nil); code != 401 {
		t.Fatalf("token used outside its IP allow-list: %d", code)
	}
	local, _ := mint(map[string]any{"name": "local", "days": 1, "scopes": []string{"read"}, "ip_allow": []string{"127.0.0.1", "::1"}})
	if code := e.bearer(t, local).do("GET", "/api/v1/runs", nil, nil); code != 200 {
		t.Fatalf("token inside its IP allow-list: %d", code)
	}

	// team-bound token sees the team's and org-wide rows only
	pay := e.team(t, "payments")
	e.agent(t, "pay-bot", pay)
	e.agent(t, "other-bot", e.team(t, "other"))
	e.agent(t, "shared-bot", "")
	bound, _ := mint(map[string]any{"name": "bound", "days": 1, "scopes": []string{"read"}, "team_id": pay})
	if got := names(t, e.bearer(t, bound), "/api/v1/agents"); got != "pay-bot,shared-bot" {
		t.Fatalf("team-bound token sees %q", got)
	}

	// service accounts cannot sign in interactively, and their tokens die with them
	if code := newClient(t, e.ts.URL).do("POST", "/api/v1/auth/login", map[string]string{"email": saEmail("ci-gate", e.org), "password": ""}, nil); code != 401 {
		t.Fatalf("service account password login: %d", code)
	}
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE tokens SET expires_at=now() - interval '1 second' WHERE name='runs'`)
		return err
	})
	if code := e.bearer(t, runs).do("GET", "/api/v1/runs", nil, nil); code != 401 {
		t.Fatalf("expired token: %d", code)
	}
	e.admin.must("DELETE", "/api/v1/service-accounts/"+sa.ID, nil, nil)
	if code := e.bearer(t, read).do("GET", "/api/v1/runs", nil, nil); code != 401 {
		t.Fatalf("token of a deleted service account: %d", code)
	}

	// user tokens stay unscoped unless asked
	var ut struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "mine", "days": 1}, &ut)
	if code := e.bearer(t, ut.Token).do("POST", "/api/v1/teams", map[string]string{"name": "via-token"}, nil); code != 201 {
		t.Fatalf("unscoped user token: %d", code)
	}
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "mine-ro", "days": 1, "scopes": []string{"read"}}, &ut)
	if code := e.bearer(t, ut.Token).do("POST", "/api/v1/teams", map[string]string{"name": "via-ro"}, nil); code != 403 {
		t.Fatalf("scoped user token wrote: %d", code)
	}
}

type ciIdP struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newCIIdP(t *testing.T) *ciIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	i := &ciIdP{key: key}
	i.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"%[1]s/.well-known/jwks","id_token_signing_alg_values_supported":["RS256"]}`, i.URL)
		case "/.well-known/jwks":
			fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"ci1","alg":"RS256","use":"sig","n":%q,"e":%q}]}`, b64(key.N.Bytes()), b64(big.NewInt(int64(key.E)).Bytes()))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(i.Close)
	return i
}

func jwt(header, claims map[string]any, sign func(string) []byte) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	return in + "." + b64(sign(in))
}

func (i *ciIdP) rs256(in string) []byte {
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, sum[:])
	return sig
}

func (i *ciIdP) claims(mod func(map[string]any)) map[string]any {
	now := time.Now().Unix()
	c := map[string]any{"iss": i.URL, "aud": "holdfast", "sub": "repo:acme/agents:ref:refs/heads/main", "repository": "acme/agents",
		"repository_owner": "acme", "ref": "refs/heads/main", "workflow": "gate", "run_id": "42", "iat": now, "nbf": now - 5, "exp": now + 300}
	if mod != nil {
		mod(c)
	}
	return c
}

func TestTokenExchange(t *testing.T) {
	idp := newCIIdP(t)
	e := identityServer(t, nil)
	// set after Validate: the fake issuer is plain http
	e.s.Cfg.Identity.CITrust = []config.CITrust{{Name: "gh-main", Issuer: idp.URL, Audience: "holdfast", Org: "Acme", ServiceAccount: "ci",
		Scopes: []string{"runs:read"}, TTL: config.Duration(2 * time.Hour), Claims: map[string]string{"repository": "acme/agents", "ref": "refs/heads/*"}}}
	e.admin.must("POST", "/api/v1/service-accounts", map[string]string{"name": "ci", "role": "operator"}, nil)

	exchange := func(tok string) (int, string, time.Time) {
		var out struct {
			Token     string
			ExpiresAt time.Time `json:"expires_at"`
		}
		code := newClient(t, e.ts.URL).do("POST", "/api/v1/auth/token-exchange", map[string]string{"token": tok}, &out)
		return code, out.Token, out.ExpiresAt
	}
	hdr := map[string]any{"alg": "RS256", "kid": "ci1", "typ": "JWT"}
	first := jwt(hdr, idp.claims(nil), idp.rs256)
	code, tok, exp := exchange(first)
	if code != 200 || tok == "" {
		t.Fatalf("valid exchange: %d", code)
	}
	if code, _, _ := exchange(first); code != 401 {
		t.Fatalf("the same CI token exchanged twice: %d", code)
	}
	withJTI := func(id string) string {
		return jwt(hdr, idp.claims(func(c map[string]any) { c["jti"] = id; c["run_id"] = id }), idp.rs256)
	}
	if code, _, _ := exchange(withJTI("job-1")); code != 200 {
		t.Fatalf("fresh jti: %d", code)
	}
	if code, _, _ := exchange(withJTI("job-1")); code != 401 {
		t.Fatalf("replayed jti in a re-signed token: %d", code)
	}
	if time.Until(exp) > time.Hour+time.Minute {
		t.Fatalf("exchanged token lives longer than 1h: %v", exp)
	}
	c := e.bearer(t, tok)
	if code := c.do("GET", "/api/v1/runs", nil, nil); code != 200 {
		t.Fatalf("exchanged token: %d", code)
	}
	if code := c.do("GET", "/api/v1/agents", nil, nil); code != 403 {
		t.Fatalf("exchanged token beyond its scopes: %d", code)
	}

	pub := x509.MarshalPKCS1PublicKey(&idp.key.PublicKey)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, tok := range map[string]string{
		"wrong aud":     jwt(hdr, idp.claims(func(c map[string]any) { c["aud"] = "someone-else" }), idp.rs256),
		"expired":       jwt(hdr, idp.claims(func(c map[string]any) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() }), idp.rs256),
		"not yet valid": jwt(hdr, idp.claims(func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }), idp.rs256),
		"wrong repo":    jwt(hdr, idp.claims(func(c map[string]any) { c["repository"] = "evil/agents" }), idp.rs256),
		"wrong ref":     jwt(hdr, idp.claims(func(c map[string]any) { c["ref"] = "refs/tags/v1" }), idp.rs256),
		"repo missing":  jwt(hdr, idp.claims(func(c map[string]any) { delete(c, "repository") }), idp.rs256),
		"wrong issuer":  jwt(hdr, idp.claims(func(c map[string]any) { c["iss"] = "https://token.actions.githubusercontent.com" }), idp.rs256),
		"alg none":      jwt(map[string]any{"alg": "none", "typ": "JWT"}, idp.claims(nil), func(string) []byte { return nil }),
		"hs256 confusion": jwt(map[string]any{"alg": "HS256", "kid": "ci1"}, idp.claims(nil), func(in string) []byte {
			m := hmac.New(sha256.New, pub)
			m.Write([]byte(in))
			return m.Sum(nil)
		}),
		"foreign key": jwt(hdr, idp.claims(nil), func(in string) []byte {
			sum := sha256.Sum256([]byte(in))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, other, crypto.SHA256, sum[:])
			return sig
		}),
		"tampered": func() string {
			good := jwt(hdr, idp.claims(nil), idp.rs256)
			p := strings.Split(good, ".")
			c, _ := json.Marshal(idp.claims(func(c map[string]any) { c["repository"] = "acme/agents"; c["ref"] = "refs/heads/evil" }))
			return p[0] + "." + b64(c) + "." + p[2]
		}(),
		"garbage": "not.a.jwt",
	} {
		if code, _, _ := exchange(tok); code != 401 {
			t.Errorf("%s: exchange returned %d", name, code)
		}
	}

	// a disabled service account mints nothing
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE users SET disabled=true WHERE service_account`)
		return err
	})
	if code, _, _ := exchange(withJTI("job-2")); code != 401 {
		t.Fatalf("disabled service account: %d", code)
	}
}

func TestCITrustValidation(t *testing.T) {
	cfg := testConfig()
	cfg.Identity.CITrust = []config.CITrust{{Name: "any", Issuer: "https://token.actions.githubusercontent.com", Audience: "holdfast", Org: "Acme",
		ServiceAccount: "ci", Scopes: []string{"runs:read"}, Claims: map[string]string{"ref": "refs/heads/main"}}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must pin") {
		t.Fatalf("a rule that trusts every repository was accepted: %v", err)
	}
	cfg.Identity.CITrust[0].Claims = map[string]string{"repository": "*"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a wildcard repository pin was accepted")
	}
	cfg.Identity.CITrust[0].Claims = map[string]string{"repository": "acme/agents"}
	cfg.Identity.CITrust[0].Scopes = []string{"scim"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a CI rule may not mint scim tokens")
	}
	cfg.Identity.CITrust[0].Scopes = []string{"runs:read"}
	cfg.Identity.RoleMap = map[string]string{"g": "root"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("role_map with an unknown role was accepted")
	}
}

func TestSCIM(t *testing.T) {
	e := identityServer(t, func(c *config.Server) {
		c.Identity.RoleMap = map[string]string{"HF Approvers": "approver"}
		c.Identity.TeamMap = map[string]string{"HF Payments": "payments:operator"}
	})
	var sa struct{ ID string }
	e.admin.must("POST", "/api/v1/service-accounts", map[string]string{"name": "scim", "role": "viewer"}, &sa)
	var st struct{ Token string }
	e.admin.must("POST", "/api/v1/service-accounts/"+sa.ID+"/tokens", map[string]any{"name": "okta", "days": 30, "scopes": []string{"scim"}}, &st)
	scim := func(tok, method, path string, body any, out any) int {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, e.ts.URL+path, rd)
		req.Header.Set("Content-Type", "application/scim+json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil && resp.StatusCode < 300 && len(raw) > 0 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s: %v %s", method, path, err, raw)
			}
		}
		return resp.StatusCode
	}
	tok := st.Token

	// auth: no token, a session cookie, an unscoped admin token, a token without the scim scope
	if code := scim("", "GET", "/scim/v2/Users", nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	var adminTok struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "a", "days": 1}, &adminTok)
	if code := scim(adminTok.Token, "GET", "/scim/v2/Users", nil, nil); code != 403 {
		t.Fatalf("unscoped admin token: %d", code)
	}
	if code := e.admin.do("GET", "/scim/v2/Users", nil, nil); code != 401 {
		t.Fatalf("session cookie: %d", code)
	}
	var spc map[string]any
	if code := scim(tok, "GET", "/scim/v2/ServiceProviderConfig", nil, &spc); code != 200 || spc["patch"] == nil {
		t.Fatalf("ServiceProviderConfig: %d", code)
	}
	for _, p := range []string{"/scim/v2/ResourceTypes", "/scim/v2/Schemas"} {
		if code := scim(tok, "GET", p, nil, nil); code != 200 {
			t.Fatalf("%s: %d", p, code)
		}
	}

	// Okta's create-user payload (developer.okta.com SCIM 2.0 reference)
	okta := map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "Ana.Rivera@acme.test",
		"name":        map[string]string{"givenName": "Ana", "familyName": "Rivera"},
		"emails":      []map[string]any{{"primary": true, "value": "ana.rivera@acme.test", "type": "work"}},
		"displayName": "Ana Rivera", "locale": "en-US", "externalId": "00ujl29u0le5T6Aj10h7", "groups": []any{}, "password": "1mz050nq", "active": true,
	}
	var u struct {
		ID       string
		UserName string
		Active   bool
	}
	if code := scim(tok, "POST", "/scim/v2/Users", okta, &u); code != 201 || u.UserName != "ana.rivera@acme.test" || !u.Active {
		t.Fatalf("create: %d %+v", code, u)
	}
	if code := scim(tok, "POST", "/scim/v2/Users", okta, nil); code != 409 {
		t.Fatalf("duplicate create: %d", code)
	}
	var list struct {
		TotalResults int
		Resources    []struct{ ID string }
	}
	scim(tok, "GET", "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "ana.rivera@acme.test"`), nil, &list)
	if list.TotalResults != 1 || list.Resources[0].ID != u.ID {
		t.Fatalf("filter: %+v", list)
	}
	if code := scim(tok, "GET", "/scim/v2/Users?filter="+url.QueryEscape(`userName sw "a"`), nil, nil); code != 400 {
		t.Fatalf("unsupported filter: %d", code)
	}
	scim(tok, "GET", "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "nobody@acme.test"`), nil, &list)
	if list.TotalResults != 0 {
		t.Fatal("filter for a missing user matched")
	}

	// an existing local user, signed in with a session and an API token
	var bo struct{ ID string }
	e.admin.must("POST", "/api/v1/users", map[string]any{"email": "bo@acme.test", "name": "Bo", "password": adminPW, "role": "operator"}, &bo)
	boC := newClient(t, e.ts.URL)
	boC.login("bo@acme.test", adminPW)
	var boTok struct{ Token string }
	boC.must("POST", "/api/v1/tokens", map[string]any{"name": "bo", "days": 1}, &boTok)

	// Okta group push, then Entra ID's add-member PATCH
	var g struct{ ID string }
	if code := scim(tok, "POST", "/scim/v2/Groups", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "HF Approvers", "members": []map[string]string{{"value": u.ID, "display": "ana.rivera@acme.test"}}}, &g); code != 201 {
		t.Fatalf("create group: %d", code)
	}
	role := func(id string) string {
		var r string
		e.sys(t, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT role FROM users WHERE id::text=$1`, id).Scan(&r)
		})
		return r
	}
	if role(u.ID) != "approver" {
		t.Fatalf("group did not grant its role: %s", role(u.ID))
	}
	if code := scim(tok, "PATCH", "/scim/v2/Groups/"+g.ID, map[string]any{"schemas": []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "Add", "path": "members", "value": []map[string]string{{"value": bo.ID}}}}}, nil); code != 204 {
		t.Fatalf("entra add member: %d", code)
	}
	if role(bo.ID) != "approver" {
		t.Fatal("added member not promoted")
	}
	var pg struct{ ID string }
	scim(tok, "POST", "/scim/v2/Groups", map[string]any{"displayName": "HF Payments", "members": []map[string]string{{"value": bo.ID}}}, &pg)
	var teamRole string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT m.role FROM team_members m JOIN teams t ON t.id=m.team_id WHERE t.name='payments' AND m.user_id::text=$1`, bo.ID).Scan(&teamRole)
	})
	if teamRole != "operator" {
		t.Fatalf("team_map membership: %q", teamRole)
	}
	// Entra ID's remove-member PATCH demotes
	if code := scim(tok, "PATCH", "/scim/v2/Groups/"+g.ID, map[string]any{"schemas": []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "Remove", "path": `members[value eq "` + bo.ID + `"]`}}}, nil); code != 204 {
		t.Fatalf("entra remove member: %d", code)
	}
	if role(bo.ID) != "viewer" {
		t.Fatalf("removed member not demoted: %s", role(bo.ID))
	}
	scim(tok, "DELETE", "/scim/v2/Groups/"+pg.ID, nil, nil)
	var n int
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM team_members WHERE user_id::text=$1 AND source='idp'`, bo.ID).Scan(&n)
	})
	if n != 0 {
		t.Fatal("deleting the group left its team membership")
	}

	// deprovision with Entra ID's (older) string boolean: sessions and tokens die at once
	if code := scim(tok, "PATCH", "/scim/v2/Users/"+bo.ID, map[string]any{"schemas": []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "Replace", "path": "active", "value": "False"}}}, &u); code != 200 || u.Active {
		t.Fatalf("deprovision: %d %+v", code, u)
	}
	if code := boC.do("GET", "/api/v1/me", nil, nil); code != 401 {
		t.Fatalf("session after deprovision: %d", code)
	}
	if code := e.bearer(t, boTok.Token).do("GET", "/api/v1/me", nil, nil); code != 401 {
		t.Fatalf("API token after deprovision: %d", code)
	}
	if code := newClient(t, e.ts.URL).do("POST", "/api/v1/auth/login", map[string]string{"email": "bo@acme.test", "password": adminPW}, nil); code != 401 {
		t.Fatalf("password sign-in after deprovision: %d", code)
	}
	// Okta's deactivate (no path, value object), then reactivate with PUT
	if code := scim(tok, "PATCH", "/scim/v2/Users/"+bo.ID, map[string]any{"schemas": []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "replace", "value": map[string]any{"active": true, "name": map[string]string{"givenName": "Bo"}}}}}, &u); code != 200 || !u.Active {
		t.Fatalf("okta reactivate: %d %+v", code, u)
	}
	if code := scim(tok, "PUT", "/scim/v2/Users/"+bo.ID, map[string]any{"userName": "bo@acme.test", "name": map[string]string{"givenName": "Bo", "familyName": "Lund"}, "active": false}, &u); code != 200 || u.Active {
		t.Fatalf("PUT: %d %+v", code, u)
	}

	// service accounts are invisible to SCIM; other orgs' users too
	if code := scim(tok, "GET", "/scim/v2/Users/"+sa.ID, nil, nil); code != 404 {
		t.Fatalf("service account through SCIM: %d", code)
	}
	if code := scim(tok, "DELETE", "/scim/v2/Users/"+u.ID, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code := scim(tok, "GET", "/scim/v2/Users/"+u.ID, nil, nil); code != 404 {
		t.Fatalf("get deleted: %d", code)
	}
}

func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890") // RFC 6238 appendix B, SHA-1
	for _, v := range []struct {
		t    int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		if got := totpCode(secret, v.t/30); got != v.want {
			t.Errorf("T=%d: %s, want %s", v.t, got, v.want)
		}
	}
	now := time.Unix(1234567890, 0)
	code := totpCode(secret, now.Unix()/30)
	if st, ok := totpVerify(secret, code, now, 0); !ok || st != now.Unix()/30 {
		t.Fatal("current code refused")
	}
	if _, ok := totpVerify(secret, code, now.Add(30*time.Second), 0); !ok {
		t.Fatal("one step of skew refused")
	}
	if _, ok := totpVerify(secret, code, now.Add(90*time.Second), 0); ok {
		t.Fatal("a code three steps old was accepted")
	}
	if _, ok := totpVerify(secret, code, now, now.Unix()/30); ok {
		t.Fatal("a replayed code was accepted")
	}
	if _, ok := totpVerify(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
}

// Two sign-ins racing with the same TOTP code: the conditional update on totp_last_step lets exactly one through.
func TestTOTPReplayRace(t *testing.T) {
	e := identityServer(t, func(c *config.Server) { c.Auth.LoginRateLimit = 1000 })
	_, ana := e.user(t, "ana@acme.test", "operator")
	var enr struct{ Secret string }
	ana.must("POST", "/api/v1/mfa/totp", nil, &enr)
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enr.Secret)
	step := time.Now().Unix() / totpPeriod
	ana.must("POST", "/api/v1/mfa/totp/activate", map[string]string{"code": totpCode(secret, step-1)}, nil)

	const n = 2
	toks, clients := make([]string, n), make([]*client, n)
	for i := range n {
		clients[i] = newClient(t, e.ts.URL)
		var raw map[string]any
		clients[i].must("POST", "/api/v1/auth/login", map[string]string{"email": "ana@acme.test", "password": adminPW}, &raw)
		toks[i], _ = raw["mfa_token"].(string)
	}
	// hold ana's row so every request reads the old last step and verifies the code before any of them can
	// update it: the race is forced, not left to timing
	ctx := context.Background()
	locked, release, unlocked := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		unlocked <- e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE email='ana@acme.test' FOR UPDATE`); err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	code := totpCode(secret, step)
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			codes[i] = clients[i].do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": toks[i], "code": code}, nil)
		})
	}
	for waiting, deadline := 0, time.Now().Add(15*time.Second); waiting < n; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			close(release)
			t.Fatalf("only %d of %d sign-ins reached the update", waiting, n)
		}
		if err := e.s.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock'
			AND query LIKE 'UPDATE users SET totp_last_step=%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	wg.Wait()
	if err := <-unlocked; err != nil {
		t.Fatal(err)
	}
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		} else if c != 401 {
			t.Fatalf("unexpected status %d: %v", c, codes)
		}
	}
	if ok != 1 {
		t.Fatalf("one TOTP code opened %d sessions: %v", ok, codes)
	}
}

func TestMFALogin(t *testing.T) {
	e := identityServer(t, func(c *config.Server) { c.Auth.LoginRateLimit = 1000 })
	_, ana := e.user(t, "ana@acme.test", "operator")
	var enr struct{ Secret string }
	ana.must("POST", "/api/v1/mfa/totp", nil, &enr)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enr.Secret)
	if err != nil {
		t.Fatal(err)
	}
	now := func(d time.Duration) string { return totpCode(secret, time.Now().Add(d).Unix()/totpPeriod) }
	if code := ana.do("POST", "/api/v1/mfa/totp/activate", map[string]string{"code": "000000"}, nil); code != 400 {
		t.Fatalf("activate with a wrong code: %d", code)
	}
	var act struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	ana.must("POST", "/api/v1/mfa/totp/activate", map[string]string{"code": now(-30 * time.Second)}, &act)
	if len(act.RecoveryCodes) != 10 {
		t.Fatalf("recovery codes: %v", act.RecoveryCodes)
	}

	start := func() (string, *client) {
		c := newClient(t, e.ts.URL)
		var out struct{ MFAToken string }
		var raw map[string]any
		c.must("POST", "/api/v1/auth/login", map[string]string{"email": "ana@acme.test", "password": adminPW}, &raw)
		if raw["status"] != "mfa_required" {
			t.Fatalf("login without MFA challenge: %v", raw)
		}
		out.MFAToken, _ = raw["mfa_token"].(string)
		if code := c.do("GET", "/api/v1/me", nil, nil); code != 401 {
			t.Fatal("a session before the second factor")
		}
		return out.MFAToken, c
	}
	tok, c := start()
	if code := c.do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "code": "123456"}, nil); code != 401 {
		t.Fatalf("wrong code: %d", code)
	}
	good := now(0)
	c.must("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "code": good}, nil)
	if code := c.do("GET", "/api/v1/me", nil, nil); code != 200 {
		t.Fatalf("session after MFA: %d", code)
	}
	if code := c.do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "code": good}, nil); code != 401 {
		t.Fatalf("pending sign-in reused: %d", code)
	}
	tok, c = start()
	if code := c.do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "code": good}, nil); code != 401 {
		t.Fatalf("replayed TOTP code: %d", code)
	}
	c.must("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "recovery_code": strings.ToUpper(act.RecoveryCodes[0])}, nil)
	tok, c = start()
	if code := c.do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "recovery_code": act.RecoveryCodes[0]}, nil); code != 401 {
		t.Fatalf("recovery code used twice: %d", code)
	}
	for range mfaAttempts {
		c.do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "code": "000000"}, nil)
	}
	if code := c.do("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": tok, "recovery_code": act.RecoveryCodes[1]}, nil); code != 429 {
		t.Fatalf("attempts not capped: %d", code)
	}

	// org-wide requirement: a user without a factor must enrol before getting a session
	e.admin.must("PUT", "/api/v1/identity/settings", map[string]bool{"require_mfa_local": true}, nil)
	var bo struct{ ID string }
	e.admin.must("POST", "/api/v1/users", map[string]any{"email": "bo@acme.test", "name": "Bo", "password": adminPW, "role": "viewer"}, &bo)
	bc := newClient(t, e.ts.URL)
	var raw map[string]any
	bc.must("POST", "/api/v1/auth/login", map[string]string{"email": "bo@acme.test", "password": adminPW}, &raw)
	if raw["status"] != "mfa_enroll_required" {
		t.Fatalf("required MFA not enforced: %v", raw)
	}
	mt, _ := raw["mfa_token"].(string)
	var be struct{ Secret string }
	bc.must("POST", "/api/v1/auth/mfa/enroll", map[string]string{"mfa_token": mt}, &be)
	bs, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(be.Secret)
	var fin struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	bc.must("POST", "/api/v1/auth/mfa", map[string]string{"mfa_token": mt, "code": totpCode(bs, time.Now().Unix()/totpPeriod)}, &fin)
	if len(fin.RecoveryCodes) != 10 || bc.do("GET", "/api/v1/me", nil, nil) != 200 {
		t.Fatal("enrolment during sign-in did not finish with a session and recovery codes")
	}
	// with a factor enrolled, a password alone cannot enrol another one
	bc2 := newClient(t, e.ts.URL)
	bc2.must("POST", "/api/v1/auth/login", map[string]string{"email": "bo@acme.test", "password": adminPW}, &raw)
	mt, _ = raw["mfa_token"].(string)
	if code := bc2.do("POST", "/api/v1/auth/mfa/enroll", map[string]string{"mfa_token": mt}, nil); code != 403 {
		t.Fatalf("second factor added with a password only: %d", code)
	}
}

func TestOIDCGroupMapping(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	idp := newIdP(t)
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW}
	cfg.Auth.OIDC = config.OIDC{Enabled: true, Issuer: idp.URL, ClientID: "holdfast", ClientSecret: "cs", DefaultRole: "viewer", DefaultOrg: "Acme",
		AutoProvision: true, RequireVerifiedEmail: true}
	cfg.Identity = config.Identity{GroupsClaim: "groups", RoleMap: map[string]string{"hf-approvers": "approver", "hf-admins": "admin"},
		TeamMap: map[string]string{"pay-devs": "payments:operator", "pay-leads": "payments:approver"}, RequiredGroups: []string{"hf-users"}}
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cfg.HTTP.PublicURL = ts.URL

	signIn := func(groups []string) (*client, string) {
		c := newClient(t, ts.URL)
		c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.http.Get(ts.URL + "/api/v1/auth/oidc/start")
		if err != nil {
			t.Fatal(err)
		}
		q, _ := url.ParseQuery(strings.SplitN(resp.Header.Get("Location"), "?", 2)[1])
		idp.mu.Lock()
		idp.claims = map[string]any{"email": "dee@acme.test", "email_verified": true, "groups": groups}
		idp.nonce, idp.chal = q.Get("nonce"), q.Get("code_challenge")
		idp.mu.Unlock()
		resp, err = c.http.Get(ts.URL + "/api/v1/auth/oidc/callback?code=good-code&state=" + url.QueryEscape(q.Get("state")))
		if err != nil {
			t.Fatal(err)
		}
		return c, resp.Header.Get("Location")
	}
	if _, loc := signIn([]string{"hf-approvers"}); loc != "/login?sso_error=group" {
		t.Fatalf("signed in without a required group: %s", loc)
	}
	c, loc := signIn([]string{"hf-users", "hf-approvers", "pay-devs", "pay-leads"})
	var me Principal
	if loc != "/" || c.do("GET", "/api/v1/me", nil, &me) != 200 || me.Role != Approver {
		t.Fatalf("first sign-in: %s %+v", loc, me)
	}
	if len(me.Teams) != 1 {
		t.Fatalf("team from groups: %+v", me.Teams)
	}
	for _, r := range me.Teams {
		if r != Approver {
			t.Fatalf("highest team role should win: %s", r)
		}
	}
	// removed from the group at the IdP: demoted at the next sign-in, team membership gone
	c, _ = signIn([]string{"hf-users"})
	me = Principal{}
	c.must("GET", "/api/v1/me", nil, &me)
	if me.Role != Viewer || len(me.Teams) != 0 {
		t.Fatalf("not demoted: %+v", me)
	}
	// a manual membership survives IdP syncs
	var teamID, userID string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT id::text FROM teams WHERE name='payments'`).Scan(&teamID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE email='dee@acme.test'`).Scan(&userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO team_members (org_id, team_id, user_id, role) SELECT org_id, id, $2::uuid, 'admin' FROM teams WHERE id=$1::uuid`, teamID, userID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c, _ = signIn([]string{"hf-users", "pay-devs"})
	me = Principal{}
	c.must("GET", "/api/v1/me", nil, &me)
	if me.Teams[teamID] != Admin {
		t.Fatalf("IdP sync overwrote a manual membership: %+v", me.Teams)
	}
}

func TestSuperadmin(t *testing.T) {
	e := identityServer(t, func(c *config.Server) { c.Identity.Superadmins = []string{"Admin@acme.test"} })
	_, other := e.user(t, "admin2@acme.test", "admin")
	if code := other.do("GET", "/api/v1/sys/orgs", nil, nil); code != 403 {
		t.Fatalf("a normal admin listed orgs: %d", code)
	}
	var tok struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "t", "days": 1}, &tok)
	if code := e.bearer(t, tok.Token).do("GET", "/api/v1/sys/orgs", nil, nil); code != 403 {
		t.Fatalf("super-admin powers through an API token: %d", code)
	}
	var created struct {
		ID            string
		AdminPassword string `json:"admin_password"`
	}
	e.admin.must("POST", "/api/v1/sys/orgs", map[string]any{"name": "Globex", "admin": map[string]string{"email": "boss@globex.test", "name": "Boss"}}, &created)
	if created.AdminPassword == "" {
		t.Fatal("no first-admin password")
	}
	if code := e.admin.do("POST", "/api/v1/sys/orgs", map[string]any{"name": "globex", "admin": map[string]string{"email": "x@globex.test"}}, nil); code != 409 {
		t.Fatalf("duplicate org name: %d", code)
	}
	boss := newClient(t, e.ts.URL)
	boss.login("boss@globex.test", created.AdminPassword)
	if got := names(t, boss, "/api/v1/agents"); got != "" {
		t.Fatalf("new org sees agents: %q", got)
	}
	e.agent(t, "acme-bot", "")
	if got := names(t, boss, "/api/v1/agents"); got != "" {
		t.Fatalf("org isolation broken: %q", got)
	}
	var orgs []OrgSummary
	e.admin.must("GET", "/api/v1/sys/orgs", nil, &orgs)
	if len(orgs) != 2 {
		t.Fatalf("orgs: %+v", orgs)
	}
	if code := e.admin.do("PATCH", "/api/v1/sys/orgs/"+e.org, map[string]bool{"suspended": true}, nil); code != 400 {
		t.Fatalf("suspended own org: %d", code)
	}
	e.admin.must("PATCH", "/api/v1/sys/orgs/"+created.ID, map[string]bool{"suspended": true}, nil)
	if code := boss.do("GET", "/api/v1/me", nil, nil); code != 401 {
		t.Fatalf("session in a suspended org: %d", code)
	}
	if code := newClient(t, e.ts.URL).do("POST", "/api/v1/auth/login", map[string]string{"email": "boss@globex.test", "password": created.AdminPassword}, nil); code != 403 {
		t.Fatalf("sign-in to a suspended org: %d", code)
	}
	var audit []struct{ Action string }
	e.admin.must("GET", "/api/v1/audit", nil, &audit)
	seen := ""
	for _, a := range audit {
		seen += a.Action + " "
	}
	if !strings.Contains(seen, "org.create") || !strings.Contains(seen, "org.suspend") {
		t.Fatalf("super-admin actions not audited in their own org: %s", seen)
	}
}
