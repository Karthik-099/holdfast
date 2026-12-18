package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/Karthik-099/holdfast/pkg/aibom"
)

// getAIBOM exports the org's discovered inventory as a CycloneDX 1.6 AI bill of materials.
func (s *Server) getAIBOM(w http.ResponseWriter, r *http.Request, p *Principal) error {
	rows, err := collect[TargetRow](s, r, p, targetSelect+` ORDER BY t.provider, t.integration_id, t.ref`)
	if err != nil {
		return err
	}
	assets := make([]aibom.Asset, len(rows))
	for i, t := range rows {
		assets[i] = aibom.Asset{Provider: t.Provider, Scope: t.IntegrationID, Kind: t.Kind, Name: t.Name, Ref: t.Ref,
			Attributes: t.Attributes, Signals: t.Signals, Findings: t.Findings}
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; version=1.6")
	w.Header().Set("Content-Disposition", `attachment; filename="holdfast-aibom.cdx.json"`)
	w.WriteHeader(http.StatusOK)
	return json.NewEncoder(w).Encode(aibom.Build(assets, time.Now()))
}
