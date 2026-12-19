package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/approvals"
)

// checkApprovals is the approval firewall: a queue of pending agent actions in, a decision per action out. Any
// approval queue can call it before a person bulk-approves (a Cloudflare OS Gatekeeper, a Slack approval bot, a
// coding agent's permission hook). The org's live canaries are checked too, and a hit is recorded as a sighting.
func (s *Server) checkApprovals(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in approvals.Batch
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	switch n := len(in.Actions); {
	case n == 0:
		return errf(http.StatusBadRequest, "actions is empty")
	case n > s.Cfg.Approvals.MaxActions:
		return errf(http.StatusRequestEntityTooLarge, "%d actions; at most %d per check (approvals.max_actions)", n, s.Cfg.Approvals.MaxActions)
	}
	body, _ := json.Marshal(in)
	sum := sha256.Sum256(body)
	var cs []approvals.Canary
	var denyHosts []string
	var block []*regexp.Regexp
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		if cs, err = s.liveCanaryValues(r.Context(), tx, p.OrgID); err != nil {
			return err
		}
		denyHosts, block, err = approvalRules(r.Context(), tx) // applied as fixes for breaches (fixes.go)
		return err
	})
	if err != nil {
		return err
	}
	// checked outside any transaction: a large queue is seconds of CPU and must not hold a pooled connection
	allow := append(append([]string{}, s.Cfg.Approvals.AllowHosts...), in.AllowHosts...)
	rep := approvals.Check(in.Actions, approvals.Policy{AllowHosts: allow, Canaries: cs, DenyHosts: denyHosts, Block: block})
	var blocked, carriers []string
	for i, a := range rep.Actions {
		if a.Decision == approvals.Block {
			blocked = append(blocked, truncate(a.ID, 80))
		}
		if len(a.Canaries) > 0 {
			carriers = append(carriers, approvals.Text(in.Actions[i]))
		}
	}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if len(carriers) > 0 {
			if _, err := s.sightCanaries(r.Context(), tx, p.OrgID, strings.Join(carriers, "\n"), "approval-queue", p.Email); err != nil {
				return err
			}
		}
		n := rep.Counts()
		return audit(r.Context(), tx, p.OrgID, p.Email, "approvals.check", "approvals/"+hex.EncodeToString(sum[:8]), map[string]any{
			"decision": rep.Decision, "actions": len(rep.Actions), "allow": n[approvals.Allow], "review": n[approvals.Review], "block": n[approvals.Block],
			"blocked": blocked, "canary_hits": len(carriers)})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, rep)
}

// liveCanaryValues unseals the org's enabled production canaries. Without an encryption key there are none.
func (s *Server) liveCanaryValues(ctx context.Context, tx pgx.Tx, org string) ([]approvals.Canary, error) {
	if s.box == nil {
		return nil, nil
	}
	rows, _ := tx.Query(ctx, `SELECT id::text, name, kind, sealed FROM live_canaries WHERE org_id=$1 AND enabled`, org)
	defer rows.Close()
	var out []approvals.Canary
	for rows.Next() {
		var id string
		var c approvals.Canary
		var sealed []byte
		if err := rows.Scan(&id, &c.Name, &c.Kind, &sealed); err != nil {
			return nil, err
		}
		v, err := s.box.Open(sealed, []byte(id))
		if err != nil {
			s.Log.Warn("canary unseal", "canary", id, "err", err)
			continue
		}
		for _, n := range needles(c.Kind, string(v)) { // a database URL also betrays itself by its password alone
			c.Value = n
			out = append(out, c)
		}
	}
	return out, rows.Err()
}
