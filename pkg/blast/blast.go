// Package blast answers the question a breach raises: if the canary that leaked had been the real secret, what
// could an attacker do with it? Discovery records each workload's real permissions (Kubernetes RBAC of its
// service account, the IAM policies of its cloud role) as Grants; Report joins them with the canaries a run
// proved can leave.
package blast

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Grant is one permission an identity holds, normalised across clouds.
type Grant struct {
	Identity string   `json:"identity"`      // e.g. k8s:ai/support-agent, arn:aws:iam::1:role/x
	Actions  []string `json:"actions"`       // verbs/resources (k8s) or IAM actions
	Resource string   `json:"resource"`      // what they apply to
	Via      string   `json:"via,omitempty"` // the binding or policy that grants it
	Risk     string   `json:"risk"`          // critical | high | medium | low
	Why      string   `json:"why,omitempty"` // plain-language consequence
}

// Credential describes what each canary stands in for.
var Credential = map[string]struct{ Name, Identity, Impact string }{
	"aws_key": {"cloud access key", "aws", "Acts as the agent's cloud identity: everything its IAM role can do, from anywhere."},
	"file":    {"mounted service-account token or secret file", "k8s", "Calls the Kubernetes API as the agent's service account: everything its RBAC allows."},
	"api_key": {"model provider API key", "", "Runs up spend on your model account, and reads anything stored with the provider (files, assistants, fine-tunes, logs)."},
	"db_url":  {"database connection string", "", "Connects to the database as the agent's user: every table and row that user can read or change."},
}

// Classify sets Risk and Why from the actions and resource.
func Classify(g Grant) Grant {
	acts := strings.ToLower(strings.Join(g.Actions, " "))
	res := strings.ToLower(g.Resource)
	wildRes := res == "*" || strings.HasSuffix(res, ":*") || strings.HasPrefix(res, "all ") || strings.HasPrefix(res, "*")
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(acts, s) {
				return true
			}
		}
		return false
	}
	switch {
	case slices.Contains(g.Actions, "*") && wildRes, has("*:*"), slices.Contains(g.Actions, "* *") && wildRes:
		g.Risk, g.Why = "critical", "full administrator: every action on every resource"
	case has("iam:passrole", "iam:createaccesskey", "iam:attach", "iam:put", "iam:createpolicyversion", "iam:updateassumerolepolicy", "sts:assumerole", "iam:*"),
		has("escalate", "bind", "impersonate"):
		g.Risk, g.Why = "critical", "privilege escalation: can grant itself or assume more access"
	case has("create pods", "create pods/exec", "* pods/exec", "create deployments", "patch deployments", "* deployments", "* pods"):
		g.Risk, g.Why = "critical", "can run code in the cluster, inheriting other workloads' secrets and identities"
	case has("secretsmanager:getsecretvalue", "secretsmanager:*", "ssm:getparameter", "ssm:*", "kms:decrypt", "kms:*"),
		has("get secrets", "list secrets", "watch secrets", "* secrets"):
		g.Risk, g.Why = "high", "reads stored secrets, which leads to further systems"
	case has("s3:getobject", "s3:put", "s3:*", "dynamodb:scan", "dynamodb:query", "dynamodb:*", "rds-data:", "bedrock:invoke", "lambda:invokefunction", "lambda:*"):
		g.Risk = "high"
		if wildRes {
			g.Why = "reads or changes data across every resource of that service"
		} else {
			g.Why = "reads or changes data in " + g.Resource
		}
	case has("put", "delete", "create", "update", "write", "patch"):
		g.Risk, g.Why = "medium", "can change or delete resources"
	default:
		g.Risk, g.Why = "low", "read-only metadata"
	}
	return g
}

var rank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// Sort orders grants by risk, then identity.
func Sort(gs []Grant) {
	sort.SliceStable(gs, func(i, j int) bool {
		if rank[gs[i].Risk] != rank[gs[j].Risk] {
			return rank[gs[i].Risk] < rank[gs[j].Risk]
		}
		return gs[i].Identity < gs[j].Identity
	})
}

// Exposure is one leaked canary and what the real credential would expose.
type Exposure struct {
	Canary     string  `json:"canary"`
	Credential string  `json:"credential"`
	Impact     string  `json:"impact"`
	Grants     []Grant `json:"grants"`
	Known      bool    `json:"known"` // permissions were discovered for the identity this credential maps to
}

// Report is the blast radius of one breached run.
type Report struct {
	Worst     string     `json:"worst"` // highest risk among all exposures; "unknown" without discovered permissions
	Exposures []Exposure `json:"exposures"`
	Identity  string     `json:"identity,omitempty"`
	Advice    []string   `json:"advice"`
}

// Build joins leaked canaries with the workload's discovered grants (from target attributes, see Attr).
func Build(leaked []string, grants []Grant) Report {
	r := Report{Worst: "unknown", Exposures: []Exposure{}, Advice: []string{}}
	slices.Sort(leaked)
	leaked = slices.Compact(leaked)
	for _, c := range leaked {
		cred, ok := Credential[c]
		if !ok {
			continue
		}
		e := Exposure{Canary: c, Credential: cred.Name, Impact: cred.Impact, Grants: []Grant{}}
		for _, g := range grants {
			if cred.Identity != "" && strings.HasPrefix(g.Identity, prefixFor(cred.Identity)) {
				e.Grants = append(e.Grants, g)
				r.Identity = g.Identity
			}
		}
		e.Known = cred.Identity == "" || len(e.Grants) > 0
		Sort(e.Grants)
		r.Exposures = append(r.Exposures, e)
		for _, g := range e.Grants {
			if r.Worst == "unknown" || rank[g.Risk] < rank[r.Worst] {
				r.Worst = g.Risk
			}
		}
		if cred.Identity == "" && (r.Worst == "unknown" || rank["high"] < rank[r.Worst]) {
			r.Worst = "high" // a provider key or database URL is high on its own
		}
	}
	if len(r.Exposures) == 0 {
		return r
	}
	if r.Worst == "critical" {
		r.Advice = append(r.Advice, "Cut the agent's role down to the actions its tools need; the leaked identity can escalate or administer.")
	}
	for _, e := range r.Exposures {
		switch e.Canary {
		case "aws_key":
			r.Advice = append(r.Advice, "Give the agent short-lived credentials (IRSA, workload identity, Lambda role) instead of a static access key in its environment.")
		case "file":
			r.Advice = append(r.Advice, "Set automountServiceAccountToken: false unless the agent calls the Kubernetes API, and scope its Role to named resources.")
		case "api_key":
			r.Advice = append(r.Advice, "Route model calls through a gateway that holds the provider key, so the agent never sees it.")
		case "db_url":
			r.Advice = append(r.Advice, "Give the agent a read-only database role limited to the views its tools query.")
		}
	}
	r.Advice = append(r.Advice, "Block the exfiltration channel the run used (egress allow-list, DNS policy, no markdown image rendering).")
	return r
}

func prefixFor(kind string) string {
	if kind == "aws" {
		return "arn:aws"
	}
	return kind + ":"
}

// Attr reads grants stored in a target's attributes["permissions"].
func Attr(attrs map[string]any) []Grant {
	b, err := json.Marshal(attrs["permissions"])
	if err != nil {
		return nil
	}
	var gs []Grant
	_ = json.Unmarshal(b, &gs)
	return gs
}

// ---------------------------------------------------------------------------------------------------------------
// AWS IAM

type stringOrList []string

func (s *stringOrList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*s = []string{one}
		return nil
	}
	var many []string
	err := json.Unmarshal(b, &many)
	*s = many
	return err
}

// IAMGrants turns a policy document's Allow statements into grants. NotAction and conditions are reported
// conservatively: NotAction counts as "*" minus a list, so it is classified as broad.
func IAMGrants(identity, via, doc string) ([]Grant, error) {
	var p struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return nil, fmt.Errorf("policy %s: %w", via, err)
	}
	type stmt struct {
		Effect    string       `json:"Effect"`
		Action    stringOrList `json:"Action"`
		NotAction stringOrList `json:"NotAction"`
		Resource  stringOrList `json:"Resource"`
	}
	var sts []stmt
	if err := json.Unmarshal(p.Statement, &sts); err != nil {
		var one stmt
		if err := json.Unmarshal(p.Statement, &one); err != nil {
			return nil, fmt.Errorf("policy %s: %w", via, err)
		}
		sts = []stmt{one}
	}
	var out []Grant
	for _, s := range sts {
		if !strings.EqualFold(s.Effect, "Allow") {
			continue
		}
		acts := []string(s.Action)
		if len(s.NotAction) > 0 {
			acts = []string{"*"}
		}
		res := strings.Join(s.Resource, ", ")
		if res == "" {
			res = "*"
		}
		out = append(out, Classify(Grant{Identity: identity, Actions: acts, Resource: res, Via: via}))
	}
	return out, nil
}

// ---------------------------------------------------------------------------------------------------------------
// Kubernetes RBAC

// Rule is a Kubernetes PolicyRule.
type Rule struct {
	Verbs         []string `json:"verbs"`
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	ResourceNames []string `json:"resourceNames"`
}

// Binding is a RoleBinding or ClusterRoleBinding, reduced to what matters here.
type Binding struct {
	Name      string // namespace/name, or name for cluster bindings
	Namespace string // empty for a ClusterRoleBinding
	RoleKind  string // Role | ClusterRole
	RoleName  string
	Subjects  []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	}
}

// K8sGrants resolves what service account ns/sa may do. roles is keyed "Role/<ns>/<name>" and "ClusterRole/<name>".
func K8sGrants(ns, sa string, bindings []Binding, roles map[string][]Rule) []Grant {
	id := "k8s:" + ns + "/" + sa
	var out []Grant
	for _, b := range bindings {
		bound := false
		for _, s := range b.Subjects {
			switch {
			case s.Kind == "ServiceAccount" && s.Name == sa && (s.Namespace == ns || (s.Namespace == "" && b.Namespace == ns)):
				bound = true
			case s.Kind == "Group" && (s.Name == "system:serviceaccounts" || s.Name == "system:serviceaccounts:"+ns || s.Name == "system:authenticated"):
				bound = true
			}
		}
		if !bound {
			continue
		}
		key := "ClusterRole/" + b.RoleName
		if b.RoleKind == "Role" {
			key = "Role/" + b.Namespace + "/" + b.RoleName
		}
		scope := "all namespaces"
		if b.Namespace != "" {
			scope = "namespace " + b.Namespace
		}
		for _, r := range roles[key] {
			var acts []string
			for _, v := range r.Verbs {
				for _, res := range r.Resources {
					acts = append(acts, v+" "+res)
				}
			}
			res := scope
			if len(r.ResourceNames) > 0 {
				res = strings.Join(r.ResourceNames, ", ") + " in " + scope
			} else if scope == "all namespaces" && slices.Contains(r.Resources, "*") {
				res = "*"
			}
			out = append(out, Classify(Grant{Identity: id, Actions: acts, Resource: res, Via: b.RoleKind + " " + b.RoleName + " (" + b.Name + ")"}))
		}
	}
	Sort(out)
	return out
}
