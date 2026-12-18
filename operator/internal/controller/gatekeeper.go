package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// GatekeeperProvider answers OPA Gatekeeper's external data requests (externaldata.gatekeeper.sh/v1beta1): each key
// is an agent name and each value is Holdfast's gate decision for it ({"allowed": bool, "reasons": [...], ...}).
// Connect returns the API client to ask, so a rotated token Secret is picked up without a restart.
type GatekeeperProvider struct {
	Connect func(context.Context) (*Holdfast, error)
}

type providerItem struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value,omitempty"`
	Error string          `json:"error,omitempty"`
}

func (p *GatekeeperProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Request struct {
			Keys []string `json:"keys"`
		} `json:"request"`
	}
	resp := struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Response   struct {
			Idempotent  bool           `json:"idempotent"`
			Items       []providerItem `json:"items"`
			SystemError string         `json:"systemError,omitempty"`
		} `json:"response"`
	}{APIVersion: "externaldata.gatekeeper.sh/v1beta1", Kind: "ProviderResponse"}
	resp.Response.Idempotent = true
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		resp.Response.SystemError = "bad request: " + err.Error()
	} else if api, err := p.Connect(ctx); err != nil {
		resp.Response.SystemError = err.Error()
	} else {
		for _, k := range req.Request.Keys {
			it := providerItem{Key: k}
			if d, err := api.Gate(ctx, k); err != nil {
				it.Error = err.Error()
			} else {
				it.Value = d
			}
			resp.Response.Items = append(resp.Response.Items, it)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
