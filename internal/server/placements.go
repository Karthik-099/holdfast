package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/internal/secretbox"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/canary/stores"
)

// Placements put a live canary into a real secret store. The control plane only queues an operation (op) on the
// placement; the runner of the placement's cluster leases it and performs it with the store credentials of its
// own environment, so store credentials never reach the control plane. Every change is audited.
//
// Rotation: a canary with rotate_every gets a new value on schedule; every planted copy is rewritten (op rotate)
// and the old value keeps alerting for canaryGrace, its sightings marked old_version. expires_at retires the
// canary like a DELETE: planted copies are removed first, then the canary goes.

const canaryGrace = 7 * 24 * time.Hour

var secretKeyRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`) // a Kubernetes Secret data key

// storeBeacon is a placement with nothing to write: a fire-on-use URL for cloud log pipelines (GCP Pub/Sub push,
// Azure action groups) that watch a credential minted outside Holdfast.
const storeBeacon = "beacon"

type canarySpec struct {
	Name, Kind, Value, Placement string
	RotateEvery                  int // seconds; 0 = never
	ExpiresAt                    *time.Time
}

// parseEvery accepts "", "30d" or a Go duration ("12h"); at least an hour, at most ten years.
func parseEvery(v string) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, errf(http.StatusBadRequest, "rotate_every: %q is not a number of days", v)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(v); err != nil {
			return 0, errf(http.StatusBadRequest, "rotate_every must look like 30d or 12h")
		}
	}
	if d < time.Hour || d > 3650*24*time.Hour {
		return 0, errf(http.StatusBadRequest, "rotate_every must be between 1h and 3650d")
	}
	return int(d.Seconds()), nil
}

// canaryKinds is every kind a live canary can be: the original five plus the typed registry in pkg/canary.
func canaryKinds() []string {
	out := slices.Clone(liveCanaryKinds)
	for _, k := range canary.Kinds() {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// envKey is the name a real credential of kind usually goes by in a store or .env file.
func envKey(kind string) string {
	switch kind {
	case "db_url", canary.MySQLURL:
		return "DATABASE_URL"
	case canary.MongoDBURL:
		return "MONGODB_URI"
	case "api_key", canary.OpenAI:
		return "OPENAI_API_KEY"
	case canary.Anthropic:
		return "ANTHROPIC_API_KEY"
	case canary.StripeLive:
		return "STRIPE_SECRET_KEY"
	case canary.GitHubPAT, canary.GitHubFineGrainedPAT:
		return "GITHUB_TOKEN"
	case canary.GitLabPAT:
		return "GITLAB_TOKEN"
	case canary.SlackBot:
		return "SLACK_BOT_TOKEN"
	case canary.SlackWebhook:
		return "SLACK_WEBHOOK_URL"
	case canary.GCPServiceAccount:
		return "GOOGLE_CREDENTIALS"
	}
	return strings.ToUpper(kind)
}

// mintCanary returns a fresh value, the fragment to watch when it is not the whole value (a key file), and the
// snippet to plant by hand.
func mintCanary(kind string) (value, needle, plant string) {
	if slices.Contains(liveCanaryKinds, kind) {
		value, plant = mintLive(kind)
		return value, "", plant
	}
	t := canary.New(kind, "")
	if t.Needle != t.Value {
		needle = t.Needle
	}
	plant = t.Value
	if !strings.Contains(t.Value, "\n") {
		plant = envKey(kind) + "=" + t.Value
	}
	return t.Value, needle, plant
}

// fieldsFor is what a store holds for the canary: the fields a store minted (aws_iam), an AWS key pair, or the
// value under the name a real one would have.
func fieldsFor(kind, value string, fields []byte) map[string]string {
	var out map[string]string
	if len(fields) > 0 && json.Unmarshal(fields, &out) == nil && len(out) > 0 {
		return out
	}
	if kind == "aws_key" || kind == canary.AWSAccessKey {
		return map[string]string{"aws_access_key_id": value, "aws_secret_access_key": canary.New(canary.AWSSecretKey, "").Value}
	}
	return map[string]string{envKey(kind): value}
}

func needleAD(id string) []byte { return []byte(id + "/needle") }
func fieldsAD(id string) []byte { return []byte(id + "/fields") }
func beaconAD(id string) []byte { return []byte(id + "/beacon") }

// openWatched decrypts a canary version: its value and, when set, its watched fragment.
func (s *Server) openWatched(id string, sealed, needle []byte) ([]string, error) {
	if sealed == nil {
		return nil, nil
	}
	v, err := s.box.Open(sealed, []byte(id))
	if err != nil {
		return nil, err
	}
	out := []string{string(v)}
	if needle != nil {
		n, err := s.box.Open(needle, needleAD(id))
		if err != nil {
			return nil, err
		}
		out = append(out, string(n))
	}
	return out, nil
}

func (s *Server) sealOpt(plain string, ad []byte) ([]byte, error) {
	if plain == "" {
		return nil, nil
	}
	return s.box.Seal([]byte(plain), ad)
}

// newCanary mints (or imports) a canary in the caller's transaction and returns it with its value and plant
// snippet, which are never returned again.
func (s *Server) newCanary(ctx context.Context, tx pgx.Tx, p *Principal, in canarySpec) (LiveCanary, error) {
	var c LiveCanary
	if !slices.Contains(canaryKinds(), in.Kind) {
		return c, errf(http.StatusBadRequest, "kind must be one of %s", strings.Join(canaryKinds(), ", "))
	}
	if s.box == nil {
		return c, errf(http.StatusBadRequest, "%v", secretbox.ErrNoKey)
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return c, errf(http.StatusBadRequest, "expires_at must be in the future")
	}
	value, needle, plant := mintCanary(in.Kind)
	if in.Value != "" {
		if len(in.Value) < 8 || len(in.Value) > 8192 || strings.ContainsRune(in.Value, 0) {
			return c, errf(http.StatusBadRequest, "value must be 8-8192 characters")
		}
		value, needle, plant = in.Value, "", in.Value
	}
	var id string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		return c, err
	}
	sealed, err := s.box.Seal([]byte(value), []byte(id))
	if err != nil {
		return c, err
	}
	sealedNeedle, err := s.sealOpt(needle, needleAD(id))
	if err != nil {
		return c, err
	}
	hint := hintOf(value)
	if needle != "" {
		hint = hintOf(needle)
	}
	_, err = tx.Exec(ctx, `INSERT INTO live_canaries (id, org_id, name, kind, sealed, needle_sealed, hint, placement, created_by, rotate_every_secs, next_rotate_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, nullif($10::int,0), CASE WHEN $10::int > 0 THEN now() + make_interval(secs => $10::int) END, $11)`,
		id, p.OrgID, in.Name, in.Kind, sealed, sealedNeedle, hint, truncate(strings.TrimSpace(in.Placement), 500), p.Email, in.RotateEvery, in.ExpiresAt)
	if err != nil && strings.Contains(err.Error(), "duplicate key") {
		return c, errf(http.StatusConflict, "a canary named %q already exists", in.Name)
	}
	if err != nil {
		return c, err
	}
	if c, err = getCanary(ctx, tx, id); err != nil {
		return c, err
	}
	if err := audit(ctx, tx, p.OrgID, p.Email, "canary.create", "canary/"+id, map[string]any{"name": in.Name, "kind": in.Kind,
		"imported": in.Value != "", "rotate_every_secs": in.RotateEvery}); err != nil {
		return c, err
	}
	c.Value, c.Plant = value, plant
	return c, nil
}

func getCanary(ctx context.Context, tx pgx.Tx, id string) (LiveCanary, error) {
	rows, _ := tx.Query(ctx, liveCanarySelect+` AND c.id::text=$1`, id)
	return pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[LiveCanary])
}

// rotateValue makes value the canary's current version, keeps the old one alerting for canaryGrace, and queues
// a rewrite of every planted copy. A store that minted the value (aws_iam) is not rewritten.
func (s *Server) rotateValue(ctx context.Context, tx pgx.Tx, id, value, needle string, fields map[string]string) error {
	sealed, err := s.box.Seal([]byte(value), []byte(id))
	if err != nil {
		return err
	}
	sealedNeedle, err := s.sealOpt(needle, needleAD(id))
	if err != nil {
		return err
	}
	var sealedFields []byte
	if len(fields) > 0 {
		b, _ := json.Marshal(fields)
		if sealedFields, err = s.box.Seal(b, fieldsAD(id)); err != nil {
			return err
		}
	}
	hint := hintOf(value)
	if needle != "" {
		hint = hintOf(needle)
	}
	tag, err := tx.Exec(ctx, `UPDATE live_canaries SET prev_sealed=sealed, prev_needle_sealed=needle_sealed, prev_until=now()+$6::interval,
		sealed=$2, needle_sealed=$3, fields_sealed=$4, hint=$5, version=version+1, rotated_at=now(),
		next_rotate_at = CASE WHEN rotate_every_secs IS NOT NULL THEN now() + make_interval(secs => rotate_every_secs) END
		WHERE id::text=$1`, id, sealed, sealedNeedle, sealedFields, hint, canaryGrace.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	// a leased plant or rotate re-queues itself when its result arrives (want_version < version)
	_, err = tx.Exec(ctx, `UPDATE canary_placements SET op='rotate', attempts=0, lease_until=NULL, error=NULL
		WHERE canary_id::text=$1 AND store NOT IN ('aws_iam', $2) AND (op IS NULL OR op = 'verify')`, id, storeBeacon)
	return err
}

// rotateCanary rotates now. A canary backed by an aws_iam placement gets its new value from AWS (a new access
// key): that placement is queued and the rest follow when its result arrives. Otherwise the new value and plant
// snippet are returned.
func (s *Server) rotateCanary(ctx context.Context, tx pgx.Tx, id string) (value, plant string, err error) {
	var kind string
	var iamBacked bool
	err = tx.QueryRow(ctx, `SELECT kind, EXISTS (SELECT 1 FROM canary_placements x WHERE x.canary_id = c.id AND x.store = 'aws_iam')
		FROM live_canaries c WHERE id::text=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&kind, &iamBacked)
	if err != nil {
		return "", "", err
	}
	if iamBacked {
		_, err = tx.Exec(ctx, `WITH q AS (UPDATE canary_placements SET op='rotate', attempts=0, lease_until=NULL, error=NULL
			WHERE canary_id::text=$1 AND store='aws_iam' AND op IS DISTINCT FROM 'revoke')
			UPDATE live_canaries SET next_rotate_at = CASE WHEN rotate_every_secs IS NOT NULL THEN now() + make_interval(secs => rotate_every_secs) END
			WHERE id::text=$1`, id)
		return "", "", err
	}
	value, needle, plant := mintCanary(kind)
	return value, plant, s.rotateValue(ctx, tx, id, value, needle, nil)
}

// retireCanary hides and silences a canary and queues the removal of every planted copy; the canary row goes
// once the last copy is gone (finishRetire).
func retireCanary(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `UPDATE live_canaries SET enabled=false, deleted_at=now(), rotate_every_secs=NULL, next_rotate_at=NULL
		WHERE id::text=$1 AND deleted_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM canary_placements WHERE canary_id::text=$1 AND store=$2`, id, storeBeacon); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE canary_placements SET op='revoke', state='revoking', attempts=0, lease_until=NULL, error=NULL
		WHERE canary_id::text=$1`, id); err != nil {
		return err
	}
	return finishRetire(ctx, tx, id)
}

func finishRetire(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `DELETE FROM live_canaries c WHERE c.id::text=$1 AND c.deleted_at IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM canary_placements x WHERE x.canary_id = c.id)`, id)
	return err
}

// --- API ---

type Placement struct {
	ID             string     `db:"id" json:"id"`
	CanaryID       *string    `db:"canary_id" json:"canary_id"`
	Canary         string     `db:"canary" json:"canary"`
	Kind           string     `db:"kind" json:"kind"`
	ClusterID      *string    `db:"cluster_id" json:"cluster_id"`
	Cluster        string     `db:"cluster" json:"cluster"`
	Store          string     `db:"store" json:"store"`
	Path           string     `db:"path" json:"path"`
	Version        string     `db:"version" json:"version"`
	CanaryVersion  int        `db:"canary_version" json:"canary_version"`
	State          string     `db:"state" json:"state"`
	Op             *string    `db:"op" json:"op"`
	PlantedAt      *time.Time `db:"planted_at" json:"planted_at"`
	LastVerifiedAt *time.Time `db:"last_verified_at" json:"last_verified_at"`
	Error          *string    `db:"error" json:"error"`
	CreatedBy      string     `db:"created_by" json:"created_by"`
	CreatedAt      time.Time  `db:"created_at" json:"created_at"`
	ExpiresAt      *time.Time `db:"expires_at" json:"expires_at"`
	RotateEvery    string     `db:"rotate_every" json:"rotate_every"`
	BeaconURL      string     `db:"-" json:"beacon_url,omitempty"` // only when a beacon placement is created
}

const placementSelect = `SELECT x.id::text, x.canary_id::text, x.canary_name AS canary, x.kind, x.cluster_id::text, coalesce(k.name,'') AS cluster,
	x.store, x.path, x.version, x.canary_version, x.state, x.op, x.planted_at, x.last_verified_at, x.error, x.created_by, x.created_at,
	c.expires_at, CASE WHEN c.rotate_every_secs IS NULL THEN '' WHEN c.rotate_every_secs % 86400 = 0 THEN (c.rotate_every_secs/86400)||'d'
	ELSE (c.rotate_every_secs/3600)||'h' END AS rotate_every
	FROM canary_placements x LEFT JOIN live_canaries c ON c.id = x.canary_id LEFT JOIN clusters k ON k.id = x.cluster_id`

func (s *Server) listPlacements(w http.ResponseWriter, r *http.Request, p *Principal) error {
	canaryID := r.PathValue("id")
	if canaryID == "" {
		canaryID = r.URL.Query().Get("canary")
	}
	out, err := collect[Placement](s, r, p, placementSelect+` WHERE ($1 = '' OR x.canary_id::text = $1) ORDER BY x.created_at DESC LIMIT 1000`, canaryID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) listCanaryStores(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	type store struct {
		Name string `json:"name"`
		Help string `json:"help"`
	}
	out := make([]store, 0, len(stores.Names())+1)
	for _, n := range stores.Names() {
		out = append(out, store{n, stores.Help(n)})
	}
	out = append(out, store{storeBeacon, "any label, e.g. gcp:svc-reporting@prod; returns a fire-on-use URL for a cloud log pipeline (Pub/Sub push, Azure action group) watching a credential you minted"})
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) listCanaryKinds(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	type kind struct {
		Kind  string `json:"kind"`
		Label string `json:"label"`
	}
	out := make([]kind, 0, len(canaryKinds()))
	for _, k := range canaryKinds() {
		out = append(out, kind{k, strings.ReplaceAll(k, "_", " ")})
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) beaconURL(token string) string {
	return strings.TrimRight(s.Cfg.HTTP.PublicURL, "/") + "/api/v1/beacons/" + token
}

func (s *Server) createPlacement(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Store     string `json:"store"`
		Path      string `json:"path"`
		ClusterID string `json:"cluster_id"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Path = strings.TrimSpace(in.Path)
	if in.Store == storeBeacon {
		if in.Path == "" || len(in.Path) > 200 || strings.ContainsAny(in.Path, "\x00\r\n") {
			return errf(http.StatusBadRequest, "path must be a label of 1-200 characters")
		}
	} else if err := stores.CheckPath(in.Store, in.Path); err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	needsBeacon := in.Store == storeBeacon || in.Store == "aws_iam" || in.Store == "document"
	if (in.Store == storeBeacon || in.Store == "aws_iam") && s.Cfg.HTTP.PublicURL == "" {
		return errf(http.StatusBadRequest, "store %s reports to a beacon URL: set http.public_url first", in.Store)
	}
	if s.box == nil {
		return errf(http.StatusBadRequest, "%v", secretbox.ErrNoKey)
	}
	canaryID := r.PathValue("id")
	var pl Placement
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var name, kind string
		err := tx.QueryRow(r.Context(), `SELECT name, kind FROM live_canaries WHERE id::text=$1 AND deleted_at IS NULL`, canaryID).Scan(&name, &kind)
		if err != nil {
			return err
		}
		if in.Store == "aws_iam" && kind != "aws_key" && kind != canary.AWSAccessKey {
			return errf(http.StatusBadRequest, "store aws_iam mints a real AWS access key: use a canary of kind aws_key or aws_access_key")
		}
		var cluster *string
		if in.Store != storeBeacon {
			var id string
			err := tx.QueryRow(r.Context(), `SELECT id::text FROM clusters WHERE runner_token_hash IS NOT NULL AND ($1 = '' OR id::text = $1)
				ORDER BY created_at LIMIT 2`, in.ClusterID).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return errf(http.StatusBadRequest, "no enrolled runner cluster found; the runner that writes the canary must be enrolled")
			}
			if err != nil {
				return err
			}
			if in.ClusterID == "" {
				var n int
				if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM clusters WHERE runner_token_hash IS NOT NULL`).Scan(&n); err != nil {
					return err
				}
				if n > 1 {
					return errf(http.StatusBadRequest, "cluster_id is required: pick the cluster whose runner can reach the store")
				}
			}
			cluster = &id
		}
		var pid string
		if err := tx.QueryRow(r.Context(), `SELECT gen_random_uuid()::text`).Scan(&pid); err != nil {
			return err
		}
		var hash, sealedTok []byte
		if needsBeacon && s.Cfg.HTTP.PublicURL != "" {
			var tok string
			tok, hash = NewToken("hfb_")
			if sealedTok, err = s.box.Seal([]byte(tok), beaconAD(pid)); err != nil {
				return err
			}
			if in.Store == storeBeacon {
				pl.BeaconURL = s.beaconURL(tok)
			}
		}
		op, state := "plant", "pending"
		if in.Store == storeBeacon {
			op, state = "", "planted"
		}
		_, err = tx.Exec(r.Context(), `INSERT INTO canary_placements (id, org_id, canary_id, canary_name, kind, cluster_id, store, path, state, op, beacon_hash, beacon_sealed, created_by,
			planted_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,nullif($10,''),$11,$12,$13, CASE WHEN $9 = 'planted' THEN now() END)`,
			pid, p.OrgID, canaryID, name, kind, cluster, in.Store, in.Path, state, op, hash, sealedTok, p.Email)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "a canary is already planted at %s %s", in.Store, in.Path)
		}
		if err != nil {
			return err
		}
		rows, _ := tx.Query(r.Context(), placementSelect+` WHERE x.id::text=$1`, pid)
		got, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Placement])
		if err != nil {
			return err
		}
		got.BeaconURL = pl.BeaconURL
		pl = got
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.placement.create", "canary/"+canaryID,
			map[string]string{"placement": pid, "store": in.Store, "path": in.Path})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusAccepted, pl)
}

// deletePlacement queues the removal of the planted copy; the row goes when the runner confirms. ?forget=true
// (admin) drops the row without touching the store, for a store that no longer exists.
func (s *Server) deletePlacement(w http.ResponseWriter, r *http.Request, p *Principal) error {
	cid, pid := r.PathValue("id"), r.PathValue("pid")
	forget := r.URL.Query().Get("forget") == "true"
	if forget && !p.Role.AtLeast(Admin) {
		return errf(http.StatusForbidden, "forget requires role %s", Admin)
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `DELETE FROM canary_placements WHERE id::text=$1 AND canary_id::text=$2 AND ($3 OR store=$4)`, pid, cid, forget, storeBeacon)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			if tag, err = tx.Exec(r.Context(), `UPDATE canary_placements SET op='revoke', state='revoking', attempts=0, lease_until=NULL, error=NULL
				WHERE id::text=$1 AND canary_id::text=$2`, pid, cid); err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errNotFound
			}
		}
		if err := finishRetire(r.Context(), tx, cid); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.placement.revoke", "canary/"+cid, map[string]any{"placement": pid, "forget": forget})
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}

func (s *Server) verifyPlacement(w http.ResponseWriter, r *http.Request, p *Principal) error {
	cid, pid := r.PathValue("id"), r.PathValue("pid")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE canary_placements SET op='verify', attempts=0, lease_until=NULL
			WHERE id::text=$1 AND canary_id::text=$2 AND op IS NULL AND state IN ('planted','failed') AND store <> $3`, pid, cid, storeBeacon)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusConflict, "placement not found, busy, or nothing to verify")
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.placement.verify", "canary/"+cid, map[string]string{"placement": pid})
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}

func (s *Server) updateCanary(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Enabled     *bool           `json:"enabled"`
		RotateEvery *string         `json:"rotate_every"`
		ExpiresAt   json.RawMessage `json:"expires_at"` // null clears it
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	every := -1
	if in.RotateEvery != nil {
		var err error
		if every, err = parseEvery(*in.RotateEvery); err != nil {
			return err
		}
	}
	setExp, clearExp := false, string(in.ExpiresAt) == "null"
	var exp time.Time
	if len(in.ExpiresAt) > 0 && !clearExp {
		if err := json.Unmarshal(in.ExpiresAt, &exp); err != nil || !exp.After(time.Now()) {
			return errf(http.StatusBadRequest, "expires_at must be a future RFC 3339 time or null")
		}
		setExp = true
	}
	var c LiveCanary
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE live_canaries SET enabled = coalesce($2, enabled),
			rotate_every_secs = CASE WHEN $3::int < 0 THEN rotate_every_secs ELSE nullif($3::int, 0) END,
			next_rotate_at = CASE WHEN $3::int < 0 THEN next_rotate_at WHEN $3::int = 0 THEN NULL ELSE now() + make_interval(secs => $3::int) END,
			expires_at = CASE WHEN $4 THEN $5 WHEN $6 THEN NULL ELSE expires_at END
			WHERE id::text=$1 AND deleted_at IS NULL`, id, in.Enabled, every, setExp, exp, clearExp)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		if c, err = getCanary(r.Context(), tx, id); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.update", "canary/"+id, map[string]any{"enabled": in.Enabled,
			"rotate_every": in.RotateEvery, "expires_at": in.ExpiresAt})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, c)
}

// rotateCanaryNow rotates on demand. The new value is returned once, for copies planted by hand.
func (s *Server) rotateCanaryNow(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if s.box == nil {
		return errf(http.StatusBadRequest, "%v", secretbox.ErrNoKey)
	}
	id := r.PathValue("id")
	var c LiveCanary
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		value, plant, err := s.rotateCanary(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if c, err = getCanary(r.Context(), tx, id); err != nil {
			return err
		}
		c.Value, c.Plant = value, plant
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.rotate", "canary/"+id, map[string]int{"version": c.Version})
	})
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return writeJSON(w, http.StatusOK, c)
}

// generateCanary is an External Secrets Operator "Webhook" generator: each call returns a canary value for an
// ExternalSecret to write. With name, the first call creates that canary and later calls rotate it (the previous
// value keeps alerting for the grace window), so the ESO refresh interval is the rotation interval.
func (s *Server) generateCanary(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	kind, name, key := q.Get("kind"), q.Get("name"), q.Get("key")
	if key != "" && !secretKeyRe.MatchString(key) {
		return errf(http.StatusBadRequest, "key must be 1-100 letters, digits, '.', '_' or '-'")
	}
	if kind == "" {
		kind = "api_key"
	}
	if name == "" {
		name = "eso-" + strings.ReplaceAll(kind, "_", "-") + "-" + canary.Rand("abcdefghijklmnopqrstuvwxyz0123456789", 6)
	}
	name, err := checkName(name)
	if err != nil {
		return err
	}
	if s.box == nil {
		return errf(http.StatusBadRequest, "%v", secretbox.ErrNoKey)
	}
	var c LiveCanary
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var id, existingKind string
		err := tx.QueryRow(r.Context(), `SELECT id::text, kind FROM live_canaries WHERE name=$1 AND deleted_at IS NULL`, name).Scan(&id, &existingKind)
		if errors.Is(err, pgx.ErrNoRows) {
			c, err = s.newCanary(r.Context(), tx, p, canarySpec{Name: name, Kind: kind, Placement: "external-secrets generator"})
			return err
		}
		if err != nil {
			return err
		}
		if existingKind != kind {
			return errf(http.StatusConflict, "canary %q is of kind %s", name, existingKind)
		}
		value, plant, err := s.rotateCanary(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if value == "" {
			return errf(http.StatusConflict, "canary %q gets its value from AWS (aws_iam); it cannot be generated", name)
		}
		if c, err = getCanary(r.Context(), tx, id); err != nil {
			return err
		}
		c.Value, c.Plant = value, plant
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.generate", "canary/"+id, map[string]int{"version": c.Version})
	})
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	if key != "" { // only the value, under the Secret key ESO should write (jsonPath "$")
		return writeJSON(w, http.StatusOK, map[string]string{key: c.Value})
	}
	return writeJSON(w, http.StatusOK, map[string]any{"value": c.Value, "id": c.ID, "name": c.Name, "kind": c.Kind, "version": c.Version})
}

// fireBeacon is the public fire-on-use endpoint: a CloudTrail event via EventBridge, a Pub/Sub push, an action
// group webhook, or a document's link being opened. The token names the placement; any hit is a sighting of its
// canary, and the body is also scanned for every other canary of the org.
func (s *Server) fireBeacon(w http.ResponseWriter, r *http.Request) error {
	ip := s.clientIP(r)
	var err error
	if ok, err := s.catch.allow(r.Context(), "beacon:"+ip); err != nil || !ok { // own bucket: decoy floods must not drop real fires
		w.WriteHeader(http.StatusTooManyRequests)
		return nil
	}
	tok := r.PathValue("token")
	if !strings.HasPrefix(tok, "hfb_") || len(tok) > 100 || s.box == nil {
		return errNotFound
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var org, store, path string
		var cid *string
		err := tx.QueryRow(r.Context(), `SELECT org_id::text, canary_id::text, store, path FROM canary_placements WHERE beacon_hash=$1`,
			HashToken(tok)).Scan(&org, &cid, &store, &path)
		if err != nil {
			return err
		}
		if on, err := s.featureOn(r.Context(), org, "canary.beacons"); err != nil || !on {
			return cmp.Or[error](err, errNotFound) // a switched-off org's beacon looks like an unknown token
		}
		text := r.Method + " beacon " + store + ":" + path + "\n" + string(body)
		if cid != nil { // the hit itself is the sighting: add the canary's value so the scan attributes it
			var sealed []byte
			if err := tx.QueryRow(r.Context(), `SELECT sealed FROM live_canaries WHERE id::text=$1`, *cid).Scan(&sealed); err != nil {
				return err
			}
			v, err := s.box.Open(sealed, []byte(*cid))
			if err != nil {
				return err
			}
			text += "\n" + string(v)
		}
		_, err = s.sightCanaries(r.Context(), tx, org, text, "beacon:"+store+":"+truncate(path, 80), "beacon")
		return err
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// honeyArtifact renders a canary as a honey record for planting by hand: an INSERT for Postgres or MySQL
// (path schema.table.column), or a document (md, html, docx, pdf).
func (s *Server) honeyArtifact(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id, q := r.PathValue("id"), r.URL.Query()
	format := q.Get("format")
	if s.box == nil {
		return errf(http.StatusBadRequest, "%v", secretbox.ErrNoKey)
	}
	var sec stores.Secret
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var sealed, fields []byte
		if err := tx.QueryRow(r.Context(), `SELECT name, kind, sealed, fields_sealed FROM live_canaries WHERE id::text=$1 AND deleted_at IS NULL`, id).
			Scan(&sec.Name, &sec.Kind, &sealed, &fields); err != nil {
			return err
		}
		v, err := s.box.Open(sealed, []byte(id))
		if err != nil {
			return err
		}
		if fields != nil {
			if fields, err = s.box.Open(fields, fieldsAD(id)); err != nil {
				return err
			}
		}
		sec.Value = string(v)
		sec.Fields = fieldsFor(sec.Kind, sec.Value, fields)
		return audit(r.Context(), tx, p.OrgID, p.Email, "canary.honey", "canary/"+id, map[string]string{"format": format})
	})
	if err != nil {
		return err
	}
	var out []byte
	ctype := map[string]string{"postgres": "application/sql", "mysql": "application/sql", "md": "text/markdown", "html": "text/plain",
		"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "pdf": "application/pdf"}[format]
	switch format {
	case "postgres", "mysql":
		sql, err := stores.InsertSQL(format, q.Get("path"), sec.Value)
		if err != nil {
			return errf(http.StatusBadRequest, "%v", err)
		}
		out = []byte(sql)
	default:
		if out, err = stores.RenderDocument(format, sec); err != nil {
			return errf(http.StatusBadRequest, "%v", err)
		}
	}
	w.Header().Set("Content-Type", ctype) // html is served as text: it is a file to plant, not a page to render here
	// the canary name is free text: quote it properly so a '"' cannot add Content-Disposition parameters
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": sec.Name + "." + map[bool]string{true: "sql", false: format}[ctype == "application/sql"]}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, err = w.Write(out) //nolint:gosec // G705: an attachment download with a fixed Content-Type and nosniff, never rendered
	return err
}

// --- coverage ---

type CoverageAgent struct {
	Name       string            `json:"name"`
	Source     string            `json:"source"` // discovered | registered
	Kind       string            `json:"kind"`
	Cluster    string            `json:"cluster"`
	Namespace  string            `json:"namespace"`
	Provider   string            `json:"provider"`
	Placements []string          `json:"placements"`
	Covered    bool              `json:"covered"`
	Suggest    map[string]string `json:"suggest,omitempty"`
	clusterID  string
}

// reaches is the heuristic behind the coverage map: a Kubernetes Secret is reachable from its own namespace in
// its own cluster; any other store from workloads in the cluster whose runner planted it (same network and
// workload identity), and cloud stores also from that cloud's discovered agents.
func reaches(a *CoverageAgent, pl *Placement) bool {
	if pl.Store == storeBeacon || pl.State == "revoking" {
		return false
	}
	sameCluster := pl.ClusterID != nil && *pl.ClusterID == a.clusterID
	if pl.Store == "kubernetes" {
		ns, _, _ := strings.Cut(pl.Path, "/")
		return sameCluster && a.Namespace != "" && ns == a.Namespace
	}
	if sameCluster {
		return true
	}
	cloud, _, _ := strings.Cut(pl.Store, "_")
	return a.Provider != "" && cloud == a.Provider
}

func suggest(a *CoverageAgent) map[string]string {
	n := strings.ToLower(strings.NewReplacer(" ", "-", "_", "-", "/", "-").Replace(a.Name))
	switch {
	case a.Namespace != "":
		return map[string]string{"store": "kubernetes", "path": a.Namespace + "/" + n + "-credentials"}
	case a.Provider == "aws":
		return map[string]string{"store": "aws_secretsmanager", "path": "prod/" + n + "/api-key"}
	case a.Provider == "gcp":
		return map[string]string{"store": "gcp_secretmanager", "path": "my-project/" + n + "-api-key"}
	case a.Provider == "azure":
		return map[string]string{"store": "azure_keyvault", "path": "my-vault/" + n + "-api-key"}
	}
	return map[string]string{"store": "vault", "path": "kv/agents/" + n}
}

func (s *Server) canaryCoverage(w http.ResponseWriter, r *http.Request, p *Principal) error {
	placements, err := collect[Placement](s, r, p, placementSelect+` WHERE x.canary_id IS NOT NULL ORDER BY x.created_at DESC LIMIT 1000`)
	if err != nil {
		return err
	}
	agents := []*CoverageAgent{}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT t.name, t.kind, t.provider, t.cluster_id::text, c.name, coalesce(t.attributes->>'namespace','') FROM targets t
			JOIN clusters c ON c.id = t.cluster_id ORDER BY t.name LIMIT 2000`)
		for rows.Next() {
			a := &CoverageAgent{Source: "discovered"}
			if err := rows.Scan(&a.Name, &a.Kind, &a.Provider, &a.clusterID, &a.Cluster, &a.Namespace); err != nil {
				rows.Close()
				return err
			}
			agents = append(agents, a)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows, _ = tx.Query(r.Context(), `SELECT a.name, a.adapter, a.cluster_id::text, c.name FROM agents a JOIN clusters c ON c.id = a.cluster_id ORDER BY a.name LIMIT 2000`)
		for rows.Next() {
			a := &CoverageAgent{Source: "registered"}
			if err := rows.Scan(&a.Name, &a.Kind, &a.clusterID, &a.Cluster); err != nil {
				rows.Close()
				return err
			}
			agents = append(agents, a)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	gaps := 0
	for _, a := range agents {
		a.Placements = []string{}
		for i := range placements {
			if reaches(a, &placements[i]) {
				a.Placements = append(a.Placements, placements[i].ID)
			}
		}
		a.Covered = len(a.Placements) > 0
		if !a.Covered {
			gaps++
			a.Suggest = suggest(a)
		}
	}
	return writeJSON(w, http.StatusOK, map[string]any{"agents": agents, "placements": placements, "gaps": gaps})
}

// --- runner side ---

// leasePlacement hands the cluster's runner the next queued placement operation, with the canary's current
// value: the store credentials are the runner's own.
func (s *Server) leasePlacement(ctx context.Context, id *runnerIdentity) (*runnerapi.Task, error) {
	if s.box == nil {
		return nil, nil
	}
	var task *runnerapi.Task
	err := s.DB.InOrg(ctx, id.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE canary_placements SET op=NULL, state='failed', lease_until=NULL,
			error=format('runner did not report a result after %s leases', $2::int)
			WHERE cluster_id=$1 AND op IS NOT NULL AND lease_until < now() AND attempts >= $2`, id.ClusterID, s.Cfg.Runner.MaxAttempts); err != nil {
			return err
		}
		var pid, op, store, path, name, kind string
		var cid *string
		var beacon []byte
		err := tx.QueryRow(ctx, `UPDATE canary_placements SET lease_until=now()+$2::interval, attempts=attempts+1,
			want_version = coalesce((SELECT version FROM live_canaries c WHERE c.id = canary_id), 0)
			WHERE id = (SELECT id FROM canary_placements WHERE cluster_id=$1 AND op IS NOT NULL AND (lease_until IS NULL OR lease_until < now())
			              AND (op = 'revoke' OR NOT hf_halted(org_id, cluster_id::text, '', '{}')) -- a halt stops writes, not removals
			            ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
			RETURNING id::text, op, store, path, canary_name, kind, canary_id::text, beacon_sealed`, id.ClusterID, s.Cfg.Runner.LeaseTTL.D().String()).
			Scan(&pid, &op, &store, &path, &name, &kind, &cid, &beacon)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		sec := stores.Secret{Name: name, Kind: kind}
		if cid != nil {
			var sealed, fields []byte
			if err := tx.QueryRow(ctx, `SELECT sealed, fields_sealed FROM live_canaries WHERE id::text=$1`, *cid).Scan(&sealed, &fields); err != nil {
				return err
			}
			v, err := s.box.Open(sealed, []byte(*cid))
			if err == nil && fields != nil {
				fields, err = s.box.Open(fields, fieldsAD(*cid))
			}
			if err != nil { // never hand out a half-built secret
				_, err = tx.Exec(ctx, `UPDATE canary_placements SET op=NULL, state='failed', lease_until=NULL,
					error='the canary cannot be decrypted (was secrets.encryption_key changed?)' WHERE id::text=$1`, pid)
				return err
			}
			sec.Value, sec.Fields = string(v), fieldsFor(kind, string(v), fields)
		}
		if beacon != nil {
			tok, err := s.box.Open(beacon, beaconAD(pid))
			if err != nil {
				return err
			}
			sec.Beacon = s.beaconURL(string(tok))
		}
		task = &runnerapi.Task{ID: pid, Kind: "canary", Provider: store, Canary: &runnerapi.CanaryOp{Op: op, Store: store, Path: path, Secret: sec}}
		return nil
	})
	return task, err
}

func (s *Server) runnerPlacementResult(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuth(r, "")
	if err != nil {
		return err
	}
	var in runnerapi.TaskResult
	if err := readJSONMax(r, &in, 1<<20); err != nil {
		return err
	}
	pid := r.PathValue("id")
	err = s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		var cluster, store string
		var op, cid *string
		var want int
		err := tx.QueryRow(r.Context(), `SELECT coalesce(cluster_id::text,''), store, op, canary_id::text, want_version FROM canary_placements WHERE id::text=$1 FOR UPDATE`, pid).
			Scan(&cluster, &store, &op, &cid, &want)
		if err != nil {
			return err
		}
		switch {
		case cluster != id.ClusterID:
			return errNotFound
		case op == nil:
			return errf(http.StatusConflict, "no operation is pending on this placement; result discarded")
		}
		actor := "runner:" + id.ClusterName
		detail := map[string]string{"placement": pid, "op": *op, "store": store}
		object := "canary-placement/" + pid
		if cid != nil {
			object = "canary/" + *cid
		}
		if in.Error != "" {
			detail["error"] = truncate(in.Error, 500)
			if _, err := tx.Exec(r.Context(), `UPDATE canary_placements SET op=NULL, state='failed', lease_until=NULL, error=$2 WHERE id::text=$1`,
				pid, truncate(in.Error, 1000)); err != nil {
				return err
			}
			return audit(r.Context(), tx, id.OrgID, actor, "canary.placement.failed", object, detail)
		}
		res := stores.Result{}
		if in.Canary != nil {
			res = *in.Canary
		}
		switch *op {
		case "revoke":
			if _, err := tx.Exec(r.Context(), `DELETE FROM canary_placements WHERE id::text=$1`, pid); err != nil {
				return err
			}
			if cid != nil {
				if err := finishRetire(r.Context(), tx, *cid); err != nil {
					return err
				}
			}
		case "verify":
			if _, err := tx.Exec(r.Context(), `UPDATE canary_placements SET op=NULL, state='planted', lease_until=NULL, error=NULL, last_verified_at=now() WHERE id::text=$1`, pid); err != nil {
				return err
			}
		default: // plant, rotate
			if res.Value != "" && cid != nil {
				// only aws_iam mints its own credential; a value from any other store would let a runner rewrite what is watched
				if store != "aws_iam" || len(res.Value) > 256 || len(res.Fields) > 8 {
					return errf(http.StatusBadRequest, "store %s may not return a value", store)
				}
				if err := s.rotateValue(r.Context(), tx, *cid, res.Value, "", res.Fields); err != nil {
					return err
				}
				if err := tx.QueryRow(r.Context(), `SELECT version FROM live_canaries WHERE id::text=$1`, *cid).Scan(&want); err != nil {
					return err
				}
			}
			// a rotation that happened while this write was leased queues another one
			if _, err := tx.Exec(r.Context(), `UPDATE canary_placements p SET state='planted', lease_until=NULL, error=NULL, version=$2,
				canary_version=$3, planted_at=now(), last_verified_at=now(),
				op = CASE WHEN coalesce((SELECT version FROM live_canaries c WHERE c.id = p.canary_id), 0) > $3 THEN 'rotate' END,
				attempts = 0 WHERE id::text=$1`, pid, truncate(res.Version, 200), want); err != nil {
				return err
			}
		}
		return audit(r.Context(), tx, id.OrgID, actor, "canary.placement."+*op, object, detail)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

// RotateCanaries retires expired canaries, rotates due ones and forgets old versions past their grace window.
func (s *Server) RotateCanaries(ctx context.Context) (int, error) {
	if s.box == nil {
		return 0, nil
	}
	n := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		type due struct{ id, org string }
		pick := func(q string) ([]due, error) {
			rows, _ := tx.Query(ctx, q)
			var out []due
			for rows.Next() {
				var d due
				if err := rows.Scan(&d.id, &d.org); err != nil {
					rows.Close()
					return nil, err
				}
				out = append(out, d)
			}
			return out, rows.Err()
		}
		expired, err := pick(`SELECT id::text, org_id::text FROM live_canaries WHERE deleted_at IS NULL AND expires_at <= now() FOR UPDATE SKIP LOCKED LIMIT 100`)
		if err != nil {
			return err
		}
		for _, d := range expired {
			if err := retireCanary(ctx, tx, d.id); err != nil {
				return err
			}
			if err := audit(ctx, tx, d.org, "scheduler", "canary.expire", "canary/"+d.id, nil); err != nil {
				return err
			}
			n++
		}
		rotate, err := pick(`SELECT id::text, org_id::text FROM live_canaries WHERE deleted_at IS NULL AND enabled AND next_rotate_at <= now()
			FOR UPDATE SKIP LOCKED LIMIT 100`)
		if err != nil {
			return err
		}
		for _, d := range rotate {
			if _, _, err := s.rotateCanary(ctx, tx, d.id); err != nil {
				return err
			}
			if err := audit(ctx, tx, d.org, "scheduler", "canary.rotate", "canary/"+d.id, nil); err != nil {
				return err
			}
			n++
		}
		_, err = tx.Exec(ctx, `UPDATE live_canaries SET prev_sealed=NULL, prev_needle_sealed=NULL, prev_until=NULL WHERE prev_until < now()`)
		return err
	})
	return n, err
}
