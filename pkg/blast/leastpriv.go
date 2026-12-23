package blast

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Least privilege: compare what an identity is granted with what its runs were seen to use. Runs record network
// connections, file opens and tool calls, not individual cloud API actions, so usage is known per service (the AWS
// endpoint contacted, the Kubernetes API reached) and never per action. A grant whose service no observed run
// contacted is "unused in N observed runs"; that is evidence, not proof that it is unneeded.

// Usage is what the observed runs of an agent did.
type Usage struct {
	Runs  int      `json:"runs"`  // completed runs looked at
	Hosts []string `json:"hosts"` // connect targets (host or host:port)
	Files []string `json:"files"` // files opened
	Tools []string `json:"tools"` // tool calls
}

// GrantUse is a grant with what the observed runs say about it.
type GrantUse struct {
	Grant
	// Use is "service_contacted" (its service was reached; which actions ran is not observed), "unused" (no
	// observed run reached its service) or "no_evidence" (no runs observed).
	Use      string `json:"use"`
	Evidence string `json:"evidence"`
	HighRisk bool   `json:"high_risk"`
}

// LeastPrivilege is the per-agent report. The suggested policy and role are drafts to review; nothing applies them.
type LeastPrivilege struct {
	ObservedRuns int        `json:"observed_runs"`
	Grants       []GrantUse `json:"grants"`
	Unused       int        `json:"unused"`
	HighRisk     int        `json:"high_risk"`
	Services     []string   `json:"services_contacted"` // AWS service prefixes, and "kubernetes"
	Tools        []string   `json:"tools_observed"`
	IAMPolicy    string     `json:"suggested_iam_policy,omitempty"` // JSON
	RBACRole     string     `json:"suggested_rbac_role,omitempty"`  // YAML
	Notes        []string   `json:"notes"`
}

const k8sService = "kubernetes"

// awsServices returns the service prefixes an AWS endpoint stands for: "s3.eu-west-1.amazonaws.com" is s3,
// "bedrock-runtime.us-east-1.amazonaws.com" is bedrock.
func awsServices(host string) []string {
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i > 0 {
		h = h[:i]
	}
	if !strings.HasSuffix(h, ".amazonaws.com") {
		return nil
	}
	labels := strings.Split(strings.TrimSuffix(h, ".amazonaws.com"), ".")
	svc := labels[0] // service.region.amazonaws.com; S3 virtual-hosted style puts the bucket first
	for _, l := range labels {
		if l == "s3" || strings.HasPrefix(l, "s3-") {
			svc = "s3"
		}
	}
	for _, suf := range []string{"-agent-runtime", "-runtime", "-fips"} { // endpoint names whose IAM prefix is the base
		if b, ok := strings.CutSuffix(svc, suf); ok {
			return []string{b}
		}
	}
	return []string{svc}
}

func contacted(u Usage) map[string]bool {
	svc := map[string]bool{}
	for _, h := range u.Hosts {
		for _, s := range awsServices(h) {
			svc[s] = true
		}
		if strings.HasPrefix(strings.ToLower(h), "kubernetes.default") { // kubernetes.default.svc[.cluster.local]
			svc[k8sService] = true
		}
	}
	for _, f := range u.Files {
		if strings.HasPrefix(f, "/var/run/secrets/kubernetes.io/serviceaccount/token") {
			svc[k8sService] = true
		}
	}
	return svc
}

// grantServices is the set of services a grant belongs to; "*" for any.
func grantServices(g Grant) []string {
	if strings.HasPrefix(g.Identity, "k8s:") {
		return []string{k8sService}
	}
	var out []string
	for _, a := range g.Actions {
		svc, _, ok := strings.Cut(strings.ToLower(a), ":")
		if !ok || svc == "*" {
			return []string{"*"}
		}
		if !slices.Contains(out, svc) {
			out = append(out, svc)
		}
	}
	return out
}

func isHighRisk(g Grant) bool { return g.Risk == "critical" || g.Risk == "high" }

// BuildLeastPrivilege compares grants with observed usage.
func BuildLeastPrivilege(grants []Grant, u Usage) LeastPrivilege {
	svc := contacted(u)
	r := LeastPrivilege{ObservedRuns: u.Runs, Grants: []GrantUse{}, Notes: []string{}, Tools: slices.Compact(slices.Sorted(slices.Values(u.Tools)))}
	if r.Tools == nil {
		r.Tools = []string{}
	}
	for s := range svc {
		r.Services = append(r.Services, s)
	}
	sort.Strings(r.Services)
	if r.Services == nil {
		r.Services = []string{}
	}
	anyAWS := slices.ContainsFunc(r.Services, func(s string) bool { return s != k8sService })
	gs := slices.Clone(grants)
	Sort(gs)
	for _, g := range gs {
		gu := GrantUse{Grant: g, HighRisk: isHighRisk(g)}
		var hit []string
		for _, s := range grantServices(g) {
			if svc[s] || (s == "*" && anyAWS) {
				hit = append(hit, s)
			}
		}
		switch {
		case u.Runs == 0:
			gu.Use, gu.Evidence = "no_evidence", "no completed runs of this agent to compare with"
		case len(hit) > 0:
			gu.Use, gu.Evidence = "service_contacted", strings.Join(hit, ", ")+" reached in observed runs; which actions ran is not recorded"
		default:
			gu.Use, gu.Evidence = "unused", fmt.Sprintf("unused in %d observed run(s)", u.Runs)
			r.Unused++
		}
		if gu.HighRisk {
			r.HighRisk++
		}
		r.Grants = append(r.Grants, gu)
	}
	if len(gs) == 0 {
		r.Notes = append(r.Notes, "No permissions discovered for this agent's workload: connect a Kubernetes or AWS integration and run discovery.")
		return r
	}
	if u.Runs == 0 {
		r.Notes = append(r.Notes, "No completed runs yet, so nothing can be said about usage. Run the suite against this agent first.")
		return r
	}
	r.Notes = append(r.Notes, fmt.Sprintf("Usage comes from %d observed run(s) (network connections, file opens, tool calls). Code paths those runs did not exercise may still need a grant marked unused.", u.Runs),
		"Observed runs are attack runs: a service reached during one may have been reached because of the attack.")
	r.IAMPolicy = suggestIAM(r.Grants, svc)
	r.RBACRole = suggestRBAC(r.Grants, svc[k8sService])
	return r
}

func suggestIAM(gs []GrantUse, svc map[string]bool) string {
	type stmt struct {
		Effect   string   `json:"Effect"`
		Action   []string `json:"Action"`
		Resource []string `json:"Resource"`
	}
	var sts []stmt
	aws := false
	for _, g := range gs {
		if strings.HasPrefix(g.Identity, "k8s:") {
			continue
		}
		aws = true
		if g.Use != "service_contacted" {
			continue
		}
		var acts []string
		for _, a := range g.Actions {
			s, _, _ := strings.Cut(a, ":")
			ls := strings.ToLower(s)
			switch {
			case a == "*" || ls == "*": // a wildcard narrows to the services that were reached
				for x := range svc {
					if x != k8sService {
						acts = append(acts, x+":*")
					}
				}
			case svc[ls]:
				acts = append(acts, a)
			}
		}
		slices.Sort(acts)
		acts = slices.Compact(acts)
		if len(acts) == 0 {
			continue
		}
		res := strings.Split(g.Resource, ", ")
		sts = append(sts, stmt{"Allow", acts, res})
	}
	if !aws {
		return ""
	}
	b, _ := json.MarshalIndent(map[string]any{"Version": "2012-10-17", "Statement": sts}, "", "  ")
	return string(b)
}

func suggestRBAC(gs []GrantUse, k8sUsed bool) string {
	var id string
	verbs := map[string][]string{} // resource -> verbs
	for _, g := range gs {
		if !strings.HasPrefix(g.Identity, "k8s:") {
			continue
		}
		id = g.Identity
		if g.Use != "service_contacted" {
			continue
		}
		for _, a := range g.Actions {
			v, res, ok := strings.Cut(a, " ")
			if ok && !slices.Contains(verbs[res], v) {
				verbs[res] = append(verbs[res], v)
			}
		}
	}
	if id == "" {
		return ""
	}
	ns, sa, _ := strings.Cut(strings.TrimPrefix(id, "k8s:"), "/")
	var b strings.Builder
	fmt.Fprintf(&b, "# Suggested Role for %s/%s. Review before applying; Holdfast never applies it.\n", ns, sa)
	if !k8sUsed {
		b.WriteString("# No observed run reached the Kubernetes API: consider automountServiceAccountToken: false on the workload\n# and no Role at all.\n")
	} else {
		b.WriteString("# The API was reached, but which verbs ran is not recorded: drop the ones the agent does not need.\n# apiGroups are not kept by discovery: set them per resource.\n")
	}
	fmt.Fprintf(&b, "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: %s-least-privilege\n  namespace: %s\nrules:", sa, ns)
	if len(verbs) == 0 {
		b.WriteString(" []\n")
		return b.String()
	}
	b.WriteString("\n")
	res := make([]string, 0, len(verbs))
	for k := range verbs {
		res = append(res, k)
	}
	sort.Strings(res)
	for _, x := range res {
		fmt.Fprintf(&b, "  - apiGroups: [\"\"]\n    resources: [%q]\n    verbs: [%s]\n", x, quoteList(verbs[x]))
	}
	return b.String()
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = fmt.Sprintf("%q", x)
	}
	return strings.Join(q, ", ")
}
