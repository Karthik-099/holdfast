package kubernetes

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// CheckAccess asks the API server, with a SubjectAccessReview, whether a service account may do something. It
// needs only create on subjectaccessreviews (Helm value accessChecks on the runner chart); nothing runs as the
// service account.
var (
	saUserRe = regexp.MustCompile(`^system:serviceaccount:([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?):([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)$`)
	verbRe   = regexp.MustCompile(`^(\*|[a-z]{1,32})$`)
	resRe    = regexp.MustCompile(`^(\*|[a-z0-9.]{1,63})(/[a-z]{1,32})?$`)
)

// apiGroups is the API group of each resource the technique catalogue checks.
var apiGroups = map[string]string{"deployments": "apps", "daemonsets": "apps", "statefulsets": "apps", "jobs": "batch",
	"roles": "rbac.authorization.k8s.io", "clusterroles": "rbac.authorization.k8s.io"}

func (p Provider) CheckAccess(ctx context.Context, env integration.Env, ck integration.AccessCheck) (integration.AccessDecision, error) {
	m := saUserRe.FindStringSubmatch(ck.Identity)
	verb, res, _ := strings.Cut(ck.Action, " ")
	if m == nil || !verbRe.MatchString(verb) || !resRe.MatchString(res) || (ck.Namespace != "" && !dnsLabel.MatchString(ck.Namespace)) || (ck.Name != "" && !dnsLabel.MatchString(ck.Name)) {
		return integration.AccessDecision{}, fmt.Errorf("not a service-account access check: %q %q", ck.Identity, ck.Action)
	}
	c, err := newClient(env)
	if err != nil {
		return integration.AccessDecision{}, err
	}
	resource, sub, _ := strings.Cut(res, "/")
	attrs := map[string]string{"namespace": ck.Namespace, "verb": verb, "group": apiGroups[resource], "resource": resource, "subresource": sub, "name": ck.Name}
	in := map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": map[string]any{
		"user": ck.Identity, "groups": []string{"system:serviceaccounts", "system:serviceaccounts:" + m[1], "system:authenticated"}, "resourceAttributes": attrs}}
	var out struct {
		Status struct {
			Allowed bool   `json:"allowed"`
			Denied  bool   `json:"denied"`
			Reason  string `json:"reason"`
		} `json:"status"`
	}
	if err := c.send(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/subjectaccessreviews", "application/json", in, &out); err != nil {
		return integration.AccessDecision{}, err
	}
	reason := out.Status.Reason
	if reason == "" {
		reason = map[bool]string{true: "allowed by RBAC", false: "no RBAC rule allows it"}[out.Status.Allowed]
	}
	return integration.AccessDecision{Allowed: out.Status.Allowed && !out.Status.Denied, Reason: truncate(reason, 500), API: "authorization.k8s.io/v1 SubjectAccessReview"}, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// cloudIdentities records the cloud identity each agent's service account is federated with (IRSA, GKE Workload
// Identity, Azure workload identity annotations), for attack paths from the cluster into the cloud. A service
// account that cannot be read (no get on serviceaccounts) is skipped.
func cloudIdentities(ctx context.Context, c *client, out []integration.Target) {
	keys := map[string]string{irsaAnnotation: "aws_role", "iam.gke.io/gcp-service-account": "gcp_service_account", "azure.workload.identity/client-id": "azure_client_id"}
	seen := map[string]map[string]string{}
	for i := range out {
		ns, _ := out[i].Attributes["namespace"].(string)
		sa, _ := out[i].Attributes["service_account"].(string)
		ann, ok := seen[ns+"/"+sa]
		if !ok && dnsLabel.MatchString(ns) && dnsLabel.MatchString(sa) {
			var obj struct {
				Metadata struct {
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
			}
			if c.get(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts/"+sa, nil, &obj) == nil {
				ann = obj.Metadata.Annotations
			}
			seen[ns+"/"+sa] = ann
		}
		for k, attr := range keys {
			if v := ann[k]; v != "" && len(v) <= 2048 {
				out[i].Attributes[attr] = v
			}
		}
	}
}
