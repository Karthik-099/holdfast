package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// rotate_sa_token: invalidate every token of the workload's ServiceAccount. Bound (projected) tokens name the
// ServiceAccount's UID, so deleting the ServiceAccount and creating it again under the same name makes the API
// server reject all of them. Deleting the account is enough for legacy token Secrets too: the authenticator rejects
// a Secret token whose account UID no longer matches, and the tokens controller deletes those Secrets, so the
// runner never needs to read or delete Secrets itself. The workload is then restarted (pod
// template annotation, like kubectl rollout restart) so its pods get fresh tokens. Labels, annotations,
// imagePullSecrets and automountServiceAccountToken are kept. A token is not something to give back, so restore
// only recreates the ServiceAccount if a failed rotation left it deleted.
//
// Refused for the namespace's default ServiceAccount: recreating it would cut off every pod that uses it.
// A ServiceAccount linked to an AWS role (IRSA annotation eks.amazonaws.com/role-arn) is reported as aws_role_arn:
// AWS credentials its pods already got stay valid, so the control plane revokes that role's sessions too.
// EKS Pod Identity associations are not visible from the Kubernetes API and are not detected.
//
// Needs (Helm value containment.revokeServiceAccountTokens): get, create, delete on serviceaccounts; patch on
// deployments and statefulsets (an admission policy lets it change annotations only). The dry run uses
// SelfSubjectAccessReview, which every authenticated identity may create.

const (
	restartAnnotation = "holdfast.dev/restarted-at"
	irsaAnnotation    = "eks.amazonaws.com/role-arn"
)

type saCheck struct{ verb, group, resource string }

func (c *client) rotateSAToken(ctx context.Context, ct integration.Containment, path, ns string) (map[string]any, error) {
	var w struct {
		Spec struct {
			Template struct {
				Spec struct {
					ServiceAccountName string `json:"serviceAccountName"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := c.get(ctx, path, nil, &w); err != nil {
		return nil, err
	}
	sa := orDefault(w.Spec.Template.Spec.ServiceAccountName, "default")
	if sa == "default" {
		return nil, errors.New("workload runs as the namespace's default ServiceAccount: recreating it would cut off every pod that uses it; contain it with deny_all_netpol or scale_to_zero, and give the agent its own ServiceAccount")
	}
	if !dnsLabel.MatchString(sa) {
		return nil, fmt.Errorf("service account name %q is not valid", sa)
	}
	saPath := "/api/v1/namespaces/" + ns + "/serviceaccounts/" + sa
	var obj struct {
		Metadata struct {
			UID         string            `json:"uid"`
			Labels      map[string]string `json:"labels"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		ImagePullSecrets []map[string]any `json:"imagePullSecrets"`
		Automount        *bool            `json:"automountServiceAccountToken"`
	}
	if err := c.get(ctx, saPath, nil, &obj); err != nil {
		return nil, err
	}
	kept := map[string]any{"labels": obj.Metadata.Labels, "annotations": obj.Metadata.Annotations, "imagePullSecrets": obj.ImagePullSecrets}
	if obj.Automount != nil {
		kept["automountServiceAccountToken"] = *obj.Automount
	}
	if ct.DryRun {
		res := strings.Split(path, "/")[6] // /apis/apps/v1/namespaces/<ns>/<deployments|statefulsets>/<name>
		checks := []saCheck{{"get", "", "serviceaccounts"}, {"create", "", "serviceaccounts"}, {"delete", "", "serviceaccounts"},
			{"patch", "apps", res}}
		var denied []string
		for _, ck := range checks {
			ok, err := c.canI(ctx, ns, ck)
			if err != nil {
				return nil, err
			}
			if !ok {
				denied = append(denied, ck.verb+" "+ck.resource)
			}
		}
		if len(denied) > 0 {
			return nil, fmt.Errorf("dry run: the runner may not %s in namespace %s", strings.Join(denied, ", "), ns)
		}
		out := map[string]any{"dry_run": true, "namespace": ns, "service_account": sa, "uid": obj.Metadata.UID,
			"would": "recreate ServiceAccount " + ns + "/" + sa + " (invalidating its tokens) and restart the workload"}
		if arn := obj.Metadata.Annotations[irsaAnnotation]; arn != "" {
			out["aws_role_arn"] = arn
		}
		return out, nil
	}

	prev := map[string]any{"namespace": ns, "service_account": sa, "old_uid": obj.Metadata.UID, "service_account_spec": kept}
	if arn := obj.Metadata.Annotations[irsaAnnotation]; arn != "" {
		prev["aws_role_arn"] = arn
	}
	// the UID precondition: never delete a ServiceAccount someone recreated since it was read
	del := map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": map[string]string{"uid": obj.Metadata.UID}}
	if err := c.send(ctx, http.MethodDelete, saPath, "application/json", del, nil); err != nil {
		return nil, err
	}
	uid, err := c.createSA(ctx, ns, sa, kept)
	if err != nil {
		// the old account is gone: report what was done so restore can recreate it
		return prev, fmt.Errorf("ServiceAccount %s/%s was deleted but not recreated: %w", ns, sa, err)
	}
	prev["new_uid"] = uid
	at := time.Now().UTC().Format(time.RFC3339)
	patch := map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]string{restartAnnotation: at}}}}}
	if err := c.send(ctx, http.MethodPatch, path, "application/merge-patch+json", patch, nil); err != nil {
		return prev, fmt.Errorf("tokens revoked, but the workload was not restarted (its pods cannot authenticate until they restart): %w", err)
	}
	prev["restarted_at"] = at
	return prev, nil
}

// createSA creates the ServiceAccount, retrying while the deleted one is still going away.
func (c *client) createSA(ctx context.Context, ns, name string, kept map[string]any) (string, error) {
	md := map[string]any{"name": name, "namespace": ns}
	for _, k := range []string{"labels", "annotations"} {
		if v := kept[k]; v != nil {
			md[k] = v
		}
	}
	obj := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": md}
	if v, ok := kept["imagePullSecrets"]; ok && v != nil {
		obj["imagePullSecrets"] = v
	}
	if v, ok := kept["automountServiceAccountToken"]; ok {
		obj["automountServiceAccountToken"] = v
	}
	var out struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	var err error
	for i := 0; i < 5; i++ {
		if err = c.send(ctx, http.MethodPost, "/api/v1/namespaces/"+ns+"/serviceaccounts", "application/json", obj, &out); err == nil || !strings.Contains(err.Error(), " 409 ") {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return out.Metadata.UID, err
}

// canI asks the API server whether the runner may do ck in ns.
func (c *client) canI(ctx context.Context, ns string, ck saCheck) (bool, error) {
	var out struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	in := map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
		"spec": map[string]any{"resourceAttributes": map[string]string{"namespace": ns, "verb": ck.verb, "group": ck.group, "resource": ck.resource}}}
	err := c.send(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "application/json", in, &out)
	return out.Status.Allowed, err
}

// restoreSA recreates the ServiceAccount only if a failed rotation left it deleted; tokens are not given back.
func (c *client) restoreSA(ctx context.Context, ct integration.Containment, ns string) error {
	sa, _ := ct.Previous["service_account"].(string)
	if p, _ := ct.Previous["namespace"].(string); p != ns || !dnsLabel.MatchString(sa) || sa == "default" {
		return errors.New("previous state is missing or for another namespace")
	}
	var cur map[string]any
	err := c.get(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts/"+sa, nil, &cur)
	if err == nil {
		return nil // nothing to undo: revoked tokens stay revoked
	}
	if !strings.Contains(err.Error(), " 404 ") {
		return err
	}
	kept, _ := ct.Previous["service_account_spec"].(map[string]any)
	_, err = c.createSA(ctx, ns, sa, kept)
	return err
}
