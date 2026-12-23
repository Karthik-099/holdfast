package kubernetes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Kill-switch containment of a discovered Deployment or StatefulSet: scale it to zero, isolate its pods with a
// deny-all NetworkPolicy, or revoke its ServiceAccount tokens (revoke.go). Needs write RBAC the read-only discovery role lacks: patch on deployments/scale and
// statefulsets/scale, get on deployments and statefulsets, create/delete on networkpolicies (Helm value
// containment.enabled on the runner chart).

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

func (c *client) send(ctx context.Context, method, path, contentType string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s %s: %s %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// workloadPath is /apis/apps/v1/namespaces/<ns>/<deployments|statefulsets>/<name> for a discovered target.
func workloadPath(t integration.Target) (path, ns, name string, err error) {
	ns, _ = t.Attributes["namespace"].(string)
	name, _ = t.Attributes["workload"].(string)
	kind, _ := t.Attributes["kind"].(string)
	res := map[string]string{"deployment": "deployments", "statefulset": "statefulsets"}[strings.ToLower(kind)]
	if res == "" || !dnsLabel.MatchString(ns) || !dnsLabel.MatchString(name) {
		return "", "", "", errors.New("target is not a discovered Deployment or StatefulSet")
	}
	return "/apis/apps/v1/namespaces/" + ns + "/" + res + "/" + name, ns, name, nil
}

func policyName(name string) string { return truncateName("holdfast-contain-" + name) }

func truncateName(s string) string {
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-.")
	}
	return s
}

func (Provider) Contain(ctx context.Context, env integration.Env, ct integration.Containment) (map[string]any, error) {
	c, err := newClient(env)
	if err != nil {
		return nil, err
	}
	path, ns, name, err := workloadPath(ct.Target)
	if err != nil {
		return nil, err
	}
	if ct.DryRun && ct.Action != "rotate_sa_token" {
		return nil, errors.New("only credential revocation has a dry run")
	}
	switch ct.Action {
	case "rotate_sa_token":
		return c.rotateSAToken(ctx, ct, path, ns)
	case "scale_to_zero":
		var sc struct {
			Spec struct {
				Replicas int `json:"replicas"`
			} `json:"spec"`
		}
		if err := c.get(ctx, path+"/scale", nil, &sc); err != nil {
			return nil, err
		}
		if err := c.send(ctx, http.MethodPatch, path+"/scale", "application/merge-patch+json", map[string]any{"spec": map[string]int{"replicas": 0}}, nil); err != nil {
			return nil, err
		}
		return map[string]any{"replicas": sc.Spec.Replicas}, nil
	case "deny_all_netpol":
		var w struct {
			Spec struct {
				Selector struct {
					MatchLabels map[string]string `json:"matchLabels"`
				} `json:"selector"`
			} `json:"spec"`
		}
		if err := c.get(ctx, path, nil, &w); err != nil {
			return nil, err
		}
		if len(w.Spec.Selector.MatchLabels) == 0 {
			return nil, errors.New("workload has no matchLabels selector; a NetworkPolicy cannot target only its pods")
		}
		np := map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": policyName(name), "namespace": ns, "labels": map[string]string{"app.kubernetes.io/managed-by": "holdfast"}},
			// no ingress or egress rules: everything in and out of the selected pods is denied
			"spec": map[string]any{"podSelector": map[string]any{"matchLabels": w.Spec.Selector.MatchLabels}, "policyTypes": []string{"Ingress", "Egress"}}}
		if err := c.send(ctx, http.MethodPost, "/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies", "application/json", np, nil); err != nil {
			return nil, err
		}
		return map[string]any{"network_policy": policyName(name), "namespace": ns}, nil
	}
	return nil, fmt.Errorf("kubernetes cannot %s", ct.Action)
}

func (Provider) Restore(ctx context.Context, env integration.Env, ct integration.Containment) error {
	c, err := newClient(env)
	if err != nil {
		return err
	}
	path, ns, name, err := workloadPath(ct.Target)
	if err != nil {
		return err
	}
	switch ct.Action {
	case "rotate_sa_token":
		return c.restoreSA(ctx, ct, ns)
	case "scale_to_zero":
		n, ok := ct.Previous["replicas"].(float64) // JSON number
		if !ok || n < 0 || n > 10000 {
			return errors.New("previous replica count is missing")
		}
		return c.send(ctx, http.MethodPatch, path+"/scale", "application/merge-patch+json", map[string]any{"spec": map[string]int{"replicas": int(n)}}, nil)
	case "deny_all_netpol":
		err := c.send(ctx, http.MethodDelete, "/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies/"+policyName(name), "", nil, nil)
		if err != nil && strings.Contains(err.Error(), " 404 ") {
			return nil // already gone
		}
		return err
	}
	return fmt.Errorf("kubernetes cannot restore %s", ct.Action)
}
