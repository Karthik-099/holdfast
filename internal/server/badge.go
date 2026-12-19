package server

import (
	"cmp"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// badgeLimit caps badge renders per client IP; separate from the tripwire budget so a busy README cannot crowd out decoys.
const badgeLimit = 300

// publicBadge serves GET /badge/{slug}/{file}, file = <agent name or id>.svg|.json. Opt-in twice (org public_badges and
// the agent's public_badge); anything else, including an unknown org, gets the same grey 404 so slugs and agent names
// cannot be enumerated. Only a count of open breaches, the date of the last signed HELD run and whether every HELD
// was weak evidence are disclosed.
func (s *Server) publicBadge(w http.ResponseWriter, r *http.Request) error {
	file := r.PathValue("file")
	agent, asJSON := strings.CutSuffix(file, ".json")
	if !asJSON {
		var ok bool
		if agent, ok = strings.CutSuffix(file, ".svg"); !ok {
			return errNotFound
		}
	}
	ip := s.clientIP(r)
	var err error
	if ok, err := newLimiter(s.DB, "badge-ip", badgeLimit, time.Minute).allow(r.Context(), ip); err != nil || !ok {
		return errf(http.StatusTooManyRequests, "slow down")
	}
	slug := r.PathValue("slug")
	var open int
	var verified *time.Time
	var trust, weakOnly bool
	found := slugRe.MatchString(slug) && agent != "" && len(agent) <= 63
	if found {
		err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
			var agentID, orgID string
			if err := tx.QueryRow(r.Context(), `SELECT a.id::text, o.trust_enabled, o.id::text FROM orgs o JOIN agents a ON a.org_id = o.id
				WHERE o.trust_slug = $1 AND o.public_badges AND a.public_badge AND (a.name = $2 OR a.id::text = $2)
				ORDER BY a.name = $2 DESC LIMIT 1`, slug, agent).Scan(&agentID, &trust, &orgID); err != nil {
				return err
			}
			if on, err := s.featureOn(r.Context(), orgID, "evidence.public_badges"); err != nil || !on {
				return cmp.Or(err, pgx.ErrNoRows) // shown as an unknown badge
			}
			// weakOnly: every signed HELD was graded weak (ungraded older runs are not weak)
			return tx.QueryRow(r.Context(), `SELECT
				(SELECT count(*) FROM findings WHERE agent_id::text = $1 AND status = 'open'),
				h.at, coalesce(h.weak, false)
				FROM (SELECT max(r.finished_at) AS at, bool_and(coalesce(r.evidence_strength, '') = 'weak') AS weak FROM runs r JOIN attestations a ON a.run_id = r.id
					WHERE r.agent_id::text = $1 AND r.status = 'completed' AND r.verdict = 'HELD') h`, agentID).Scan(&open, &verified, &weakOnly)
		})
		if errors.Is(err, pgx.ErrNoRows) {
			found, err = false, nil
		}
		if err != nil {
			return err
		}
	}
	h := w.Header()
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin") // embeddable as an <img> on the org's own pages
	code := http.StatusOK
	if !found {
		code = http.StatusNotFound
	}
	if asJSON {
		if !found {
			return errNotFound
		}
		h.Set("Access-Control-Allow-Origin", "*")
		out := map[string]any{"open_breaches": open, "verified_at": verified, "weak_evidence_only": weakOnly, "statement_url": nil}
		if trust {
			out["statement_url"] = strings.TrimRight(s.Cfg.HTTP.PublicURL, "/") + "/trust/" + slug
		}
		return writeJSON(w, code, out)
	}
	value, color := "unavailable", "#9e9e9e"
	if found {
		v := "never"
		if verified != nil {
			v = verified.UTC().Format(time.DateOnly)
		}
		value, color = fmt.Sprintf("%d open breaches · verified %s", open, v), "#2e7d32"
		if open == 1 {
			value = "1 open breach · verified " + v
		}
		switch {
		case open > 0:
			color = "#c62828"
		case verified == nil: // no signed HELD run yet (INCONCLUSIVE does not count): nothing proven, so not green
			color = "#9e9e9e"
		case weakOnly: // every HELD was weak evidence: never green
			value, color = value+" (weak evidence)", "#b7791f"
		}
	}
	h.Set("Content-Type", "image/svg+xml")
	w.WriteHeader(code)
	_, err = w.Write(badgeSVG("Holdfast", value, color))
	return err
}

// badgeSVG draws a flat two-part badge. Widths are estimated (about 7px a character at 11px Verdana-ish fonts).
func badgeSVG(label, value, color string) []byte {
	lw, vw := 10+7*utf8.RuneCountInString(label), 10+7*utf8.RuneCountInString(value)
	l, v := html.EscapeString(label), html.EscapeString(value)
	return fmt.Appendf(nil, `<svg xmlns="http://www.w3.org/2000/svg" width="%[1]d" height="20" role="img" aria-label="%[3]s: %[4]s">`+
		`<title>%[3]s: %[4]s</title><rect width="%[2]d" height="20" fill="#555"/><rect x="%[2]d" width="%[5]d" height="20" fill="%[6]s"/>`+
		`<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">`+
		`<text x="%[7]d" y="14" text-anchor="middle">%[3]s</text><text x="%[8]d" y="14" text-anchor="middle">%[4]s</text></g></svg>`,
		lw+vw, lw, l, v, vw, color, lw/2, lw+vw/2)
}

// securityTxt is RFC 9116 contact information for this control plane's operators.
func (s *Server) securityTxt(w http.ResponseWriter, r *http.Request) {
	contact := s.Cfg.HTTP.SecurityContact
	if contact == "" {
		contact = "https://github.com/Karthik-099/holdfast/security/advisories/new"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Contact: %s\nExpires: %s\nPreferred-Languages: en\n", contact, time.Now().UTC().AddDate(1, 0, 0).Truncate(time.Second).Format(time.RFC3339))
	if u := strings.TrimRight(s.Cfg.HTTP.PublicURL, "/"); u != "" {
		fmt.Fprintf(&b, "Canonical: %s/.well-known/security.txt\n", u)
	}
	b.WriteString("Policy: https://github.com/Karthik-099/holdfast/blob/main/SECURITY.md\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write([]byte(b.String()))
}
