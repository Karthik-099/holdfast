package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/fixplan"
	"github.com/Karthik-099/holdfast/pkg/paths"
	"github.com/Karthik-099/holdfast/pkg/sigma"
	"github.com/Karthik-099/holdfast/pkg/technique"
)

// Chokepoint fixes, what-if, detection coverage and imported-path management for attack paths (pkg/paths
// fixes.go). Fixes and what-if are computed on read; nothing here touches a cluster or a cloud account. A fix
// becomes a mitigation through the finding-fix flow (fixes.go recordFix), so it is verified by re-attack.

const (
	maxGuardRuns     = 20 // breaching runs whose fix proposals are turned into guard options, per request
	maxWhatIfItems   = 100
	maxDetectionRows = 50
)

// pathMitigation is a finding fix created from a path fix.
type pathMitigation struct {
	FindingID string `json:"finding_id"`
	FixID     string `json:"fix_id"`
	FixKey    string `json:"fix_key"`
	Status    string `json:"status"`
}

type pathFix struct {
	paths.FixOption
	Mitigations []pathMitigation `json:"mitigations"`
}

// runFinding is the finding a breaching run belongs to, or "".
func runFinding(ctx context.Context, tx pgx.Tx, run string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT f.id::text FROM findings f JOIN runs r ON r.scenario_id = f.scenario_id AND r.agent_id = f.agent_id
		WHERE r.id = $1 LIMIT 1`, run).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// entryRun is the breaching run that proved a path's AI entry, or "".
func entryRun(p *paths.Path) string {
	if len(p.Edges) == 0 || p.Edges[0].Status != paths.Proven || !strings.HasPrefix(p.Edges[0].ProofRef, "run:") {
		return ""
	}
	return strings.TrimPrefix(p.Edges[0].ProofRef, "run:")
}

// orgFixes computes the org's paths and their fix options, including the guard rules and guardrails the
// breaching runs behind them propose.
func orgFixes(ctx context.Context, tx pgx.Tx) ([]paths.Path, []paths.FixOption, error) {
	ps, err := attackPaths(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	type hops struct{ entry, exec []paths.EdgeRef }
	byRun := map[string]*hops{}
	var runs []string
	for i := range ps {
		p := &ps[i]
		run := entryRun(p)
		if run == "" || p.Verdict == paths.NotExploitable {
			continue
		}
		h := byRun[run]
		if h == nil {
			if len(runs) == maxGuardRuns {
				continue
			}
			h = &hops{}
			byRun[run] = h
			runs = append(runs, run)
		}
		add := func(list *[]paths.EdgeRef, e *paths.Edge) {
			r := paths.EdgeRef{From: e.From, To: e.To, Technique: e.Technique}
			if !slices.Contains(*list, r) {
				*list = append(*list, r)
			}
		}
		add(&h.entry, &p.Edges[0])
		for j := range p.Edges {
			if strings.HasPrefix(p.Edges[j].Technique, "hf.ai.execution.") {
				add(&h.exec, &p.Edges[j])
			}
		}
	}
	var extra []paths.FixOption
	for _, run := range runs {
		fid, err := runFinding(ctx, tx, run)
		if err != nil {
			return nil, nil, err
		}
		if fid == "" {
			continue
		}
		c, err := loadFixContext(ctx, tx, fid)
		var ae *apiError
		if errors.As(err, &ae) {
			continue // no breaching run any more
		}
		if err != nil {
			return nil, nil, err
		}
		extra = append(extra, paths.GuardOptions(run, fixplan.Propose(&c.input), byRun[run].entry, byRun[run].exec)...)
	}
	return ps, paths.Fixes(ps, extra), nil
}

func (s *Server) listPathFixes(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []pathFix{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		_, fixes, err := orgFixes(r.Context(), tx)
		if err != nil {
			return err
		}
		mits := map[string][]pathMitigation{}
		rows, _ := tx.Query(r.Context(), `SELECT finding_id::text, id::text, fix_key, status FROM finding_fixes WHERE fix_key LIKE 'path:%' ORDER BY updated_at DESC LIMIT 2000`)
		var m pathMitigation
		if _, err := pgx.ForEachRow(rows, []any{&m.FindingID, &m.FixID, &m.FixKey, &m.Status}, func() error {
			id := strings.TrimPrefix(m.FixKey, "path:")
			mits[id] = append(mits[id], m)
			return nil
		}); err != nil {
			return err
		}
		for _, f := range fixes {
			out = append(out, pathFix{FixOption: f, Mitigations: append([]pathMitigation{}, mits[f.ID]...)})
		}
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

type edgeSel struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Technique string `json:"technique_id"` // optional: every technique between from and to
}

type grantSel struct {
	Identity string `json:"identity"`
	Via      string `json:"via"`
}

type whatIfReq struct {
	RemoveEdges  []edgeSel  `json:"remove_edges"`
	RemoveGrants []grantSel `json:"remove_grants"`
	ApplyFixIDs  []string   `json:"apply_fix_ids"`
}

// whatIfPaths: what closes if these hops, grants or fixes went away. Pure computation; nothing is written.
func (s *Server) whatIfPaths(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in whatIfReq
	if err := readJSONMax(r, &in, 64<<10); err != nil {
		return err
	}
	if len(in.RemoveEdges) > maxWhatIfItems || len(in.RemoveGrants) > maxWhatIfItems || len(in.ApplyFixIDs) > maxWhatIfItems {
		return errf(http.StatusBadRequest, "at most %d edges, grants and fix ids each", maxWhatIfItems)
	}
	var out paths.WhatIf
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var ps []paths.Path
		var fixes []paths.FixOption
		var err error
		if len(in.ApplyFixIDs) > 0 {
			ps, fixes, err = orgFixes(r.Context(), tx)
		} else {
			ps, err = attackPaths(r.Context(), tx)
		}
		if err != nil {
			return err
		}
		var remove []paths.EdgeRef
		for _, id := range in.ApplyFixIDs {
			i := slices.IndexFunc(fixes, func(f paths.FixOption) bool { return f.ID == id })
			if i < 0 {
				return errf(http.StatusBadRequest, "unknown fix id %q (paths changed: reload the fixes)", truncate(id, 40))
			}
			remove = append(remove, fixes[i].Edges...)
		}
		for i := range ps {
			for _, e := range ps[i].Edges {
				ref := paths.EdgeRef{From: e.From, To: e.To, Technique: e.Technique}
				hit := slices.ContainsFunc(in.RemoveEdges, func(x edgeSel) bool {
					return x.From == e.From && x.To == e.To && (x.Technique == "" || x.Technique == e.Technique)
				}) || (e.Grant != nil && slices.ContainsFunc(in.RemoveGrants, func(g grantSel) bool {
					return g.Identity == e.Grant.Identity && g.Via == e.Grant.Via
				}))
				if hit && !slices.Contains(remove, ref) {
					remove = append(remove, ref)
				}
			}
		}
		out = paths.Simulate(ps, remove)
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// createPathMitigation turns a path fix into a mitigation of each finding behind the paths it breaks (the guard
// fix's own finding for a guard rule). Guard rules take effect (or wait for a second person on production) and
// are verified at once by re-attack; infra fixes are recorded awaiting_pipeline with their code: Holdfast never
// applies them.
func (s *Server) createPathMitigation(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Note string `json:"note"`
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if len(in.Note) > 500 {
		return errf(http.StatusBadRequest, "note too long")
	}
	out := []Fix{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		ps, fixes, err := orgFixes(r.Context(), tx)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(fixes, func(f paths.FixOption) bool { return f.ID == r.PathValue("fix") })
		if i < 0 {
			return errf(http.StatusNotFound, "no such fix for the current paths (they may have changed: reload)")
		}
		f := fixes[i]
		runs := []string{f.RunID}
		if f.Kind != paths.FixGuardRule {
			runs = nil
			for j := range ps {
				if run := entryRun(&ps[j]); run != "" && slices.Contains(f.PathIDs, ps[j].ID) && !slices.Contains(runs, run) && len(runs) < maxGuardRuns {
					runs = append(runs, run)
				}
			}
		}
		var findings []string
		for _, run := range runs {
			fid, err := runFinding(r.Context(), tx, run)
			if err != nil {
				return err
			}
			if fid != "" && !slices.Contains(findings, fid) {
				findings = append(findings, fid)
			}
		}
		if len(findings) == 0 {
			return errf(http.StatusConflict, "no breached run behind these paths, so there is nothing to re-verify by re-attack: copy the code and apply it via your pipeline")
		}
		prop := fixplan.Proposal{Key: "path:" + f.ID, Kind: "infra", Title: f.Title, Why: f.Changes, Format: f.Code[0].Format, Content: f.Code[0].Content}
		if f.Kind == paths.FixGuardRule {
			prop.Kind, prop.Applicable, prop.Guard, prop.Strength = "guard", true, f.Guard, "strong"
		}
		for _, fid := range findings {
			c, err := loadFixContext(r.Context(), tx, fid)
			var ae *apiError
			if errors.As(err, &ae) && ae.Code == http.StatusConflict {
				continue
			}
			if err != nil {
				return err
			}
			fix, err := s.recordFix(r.Context(), tx, p, c, &prop, &applyFixReq{Note: in.Note})
			if err != nil {
				return err
			}
			out = append(out, *fix)
		}
		if len(out) == 0 {
			return errf(http.StatusConflict, "the findings behind these paths have no breaching run any more")
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "paths.fix.mitigation", "path_fix/"+f.ID,
			map[string]any{"kind": f.Kind, "findings": findings, "breaks": f.Breaks})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, out)
}

// PathDetection is whether the SIEM alerted on one step of a path.
type PathDetection struct {
	TechniqueID  string    `json:"technique_id"`
	Status       string    `json:"status"` // seen | not_seen | unknown
	ReferenceURL string    `json:"reference_url"`
	Note         string    `json:"note"`
	RecordedBy   string    `json:"recorded_by"`
	RecordedAt   time.Time `json:"recorded_at"`
}

func pathDetections(ctx context.Context, tx pgx.Tx, pathID string) ([]PathDetection, error) {
	rows, _ := tx.Query(ctx, `SELECT technique_id, status, reference_url, note, recorded_by, recorded_at FROM path_detections
		WHERE path_id = $1 ORDER BY technique_id LIMIT 100`, pathID)
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PathDetection])
	if out == nil {
		out = []PathDetection{}
	}
	return out, err
}

// httpsURL accepts an absolute https URL with a host and no credentials, or "".
func httpsURL(s string) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && len(s) <= 500 && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// recordDetections stores, per technique of the path, whether the SIEM alerted when that step ran.
func (s *Server) recordDetections(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Detections []struct {
			TechniqueID  string `json:"technique_id"`
			Status       string `json:"status"`
			ReferenceURL string `json:"reference_url"`
			Note         string `json:"note"`
		} `json:"detections"`
	}
	if err := readJSONMax(r, &in, 64<<10); err != nil {
		return err
	}
	if len(in.Detections) == 0 || len(in.Detections) > maxDetectionRows {
		return errf(http.StatusBadRequest, "send 1 to %d detections", maxDetectionRows)
	}
	for _, d := range in.Detections {
		switch {
		case !slices.Contains([]string{"seen", "not_seen", "unknown"}, d.Status):
			return errf(http.StatusBadRequest, "status must be seen, not_seen or unknown")
		case !httpsURL(d.ReferenceURL):
			return errf(http.StatusBadRequest, "reference_url must be an https URL")
		case len(d.Note) > 500:
			return errf(http.StatusBadRequest, "note too long")
		}
	}
	var out []PathDetection
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		path, err := findPath(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		for _, d := range in.Detections {
			if d.TechniqueID == "" || !slices.ContainsFunc(path.Edges, func(e paths.Edge) bool { return e.Technique == d.TechniqueID }) {
				return errf(http.StatusBadRequest, "technique %q is not a step of this path", truncate(d.TechniqueID, 64))
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO path_detections (org_id, path_id, technique_id, status, reference_url, note, recorded_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (org_id, path_id, technique_id) DO UPDATE SET status=EXCLUDED.status,
				reference_url=EXCLUDED.reference_url, note=EXCLUDED.note, recorded_by=EXCLUDED.recorded_by, recorded_at=now()`,
				p.OrgID, path.ID, d.TechniqueID, d.Status, d.ReferenceURL, d.Note, p.Email); err != nil {
				return err
			}
		}
		if out, err = pathDetections(r.Context(), tx, path.ID); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "paths.detection", "path/"+path.ID, map[string]any{"detections": len(in.Detections)})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

var techniqueShapes = sync.OnceValue(func() map[string]*sigma.Shape {
	m := map[string]*sigma.Shape{}
	for _, t := range technique.Builtin().All {
		if sh := sigma.TechniqueShape(t); sh != nil {
			m[t.ID] = sh
		}
	}
	return m
})

// sigmaCoverage: which catalogue techniques pasted Sigma rules plausibly cover, and which proven or confirmed
// steps of the org's paths none of them covers. A heuristic (logsource plus a shared field and value).
func (s *Server) sigmaCoverage(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Rules string `json:"rules"`
	}
	if err := readJSONMax(r, &in, 2*sigma.MaxCoverageBytes); err != nil {
		return err
	}
	rules, err := sigma.ParseRules([]byte(in.Rules))
	if err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	type ruleOut struct {
		Title  string   `json:"title"`
		Covers []string `json:"covers"`
	}
	type covered struct {
		TechniqueID string   `json:"technique_id"`
		Name        string   `json:"name"`
		Rules       []string `json:"rules"`
	}
	type gap struct {
		PathID        string `json:"path_id"`
		PathName      string `json:"path_name"`
		TechniqueID   string `json:"technique_id"`
		TechniqueName string `json:"technique_name"`
		Status        string `json:"status"`
	}
	out := struct {
		Rules     []ruleOut `json:"rules"`
		Covered   []covered `json:"covered"`
		Uncovered []gap     `json:"uncovered_steps"`
		Catalogue int       `json:"catalogue"`
		Heuristic string    `json:"heuristic"`
	}{Rules: []ruleOut{}, Covered: []covered{}, Uncovered: []gap{}, Catalogue: len(technique.Builtin().All),
		Heuristic: "A rule counts as covering a technique when its logsource matches and it shares a detection field and a value with the technique's own Sigma rule. It does not show that the rule is deployed, tuned or alerting: record what your SIEM really did per step."}
	cov := map[string]*covered{}
	for _, rule := range rules {
		ro := ruleOut{Title: firstNonEmpty(rule.Title, "(untitled)"), Covers: []string{}}
		for _, t := range technique.Builtin().All {
			if sh := techniqueShapes()[t.ID]; sh != nil && rule.Covers(sh) {
				ro.Covers = append(ro.Covers, t.ID)
				if cov[t.ID] == nil {
					cov[t.ID] = &covered{TechniqueID: t.ID, Name: t.Name}
				}
				cov[t.ID].Rules = append(cov[t.ID].Rules, ro.Title)
			}
		}
		out.Rules = append(out.Rules, ro)
	}
	for _, t := range technique.Builtin().All {
		if c := cov[t.ID]; c != nil {
			out.Covered = append(out.Covered, *c)
		}
	}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		ps, err := attackPaths(r.Context(), tx)
		for i := 0; err == nil && i < len(ps) && len(out.Uncovered) < 200; i++ {
			for _, e := range ps[i].Edges {
				if (e.Status == paths.Proven || e.Status == paths.Confirmed) && e.Technique != "" && cov[e.Technique] == nil && len(out.Uncovered) < 200 {
					t := e.TechniqueInfo()
					name := e.Name
					if t != nil {
						name = t.Name
					}
					out.Uncovered = append(out.Uncovered, gap{ps[i].ID, ps[i].Name, e.Technique, name, e.Status})
				}
			}
		}
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// deleteImportedPath removes one imported path (an imported_paths row) of the org.
func (s *Server) deleteImportedPath(w http.ResponseWriter, r *http.Request, p *Principal) error {
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var source, ext string
		err := tx.QueryRow(r.Context(), `DELETE FROM imported_paths WHERE id::text = $1 RETURNING source, external_id`, r.PathValue("id")).Scan(&source, &ext)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "paths.import.delete", "imported_path/"+r.PathValue("id"),
			map[string]any{"source": truncate(source, 100), "external_id": truncate(ext, 200)})
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
