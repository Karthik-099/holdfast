package paths

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/fixplan"
	"github.com/Karthik-099/holdfast/pkg/technique"
)

// Chokepoint fixes: for the open paths (not NOT_EXPLOITABLE), the changes that remove hops, how many paths each
// breaks and the code to make the change. Nothing here applies anything: infra fixes are code for the owner's
// pipeline; guard-rule fixes are applied by the server through the normal mitigation flow.

// Fix kinds.
const (
	FixK8sRBAC      = "k8s_rbac"
	FixK8sAutomount = "k8s_automount"
	FixK8sNetpol    = "k8s_netpol"
	FixAWSDeny      = "aws_iam_deny"
	FixGuardRule    = "guard_rule" // holdfast guard rules (deny a tool, block a URL pattern), applied by Holdfast
	FixGuardrail    = "guardrail"  // the scenario's recommended guardrail (DLP, approval, prompt), applied by its owner
)

// safetyRank orders fixes that break as many paths: the least likely to break the app first.
var safetyRank = map[string]int{"low_risk": 0, "review": 1, "may_break": 2}

// EdgeRef names one hop.
type EdgeRef struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Technique string `json:"technique_id"`
}

func (e EdgeRef) key() string { return e.From + "\x00" + e.To + "\x00" + e.Technique }

func refOf(e *Edge) EdgeRef { return EdgeRef{e.From, e.To, e.Technique} }

// FixCode is one file of a fix.
type FixCode struct {
	Label    string `json:"label"`
	Format   string `json:"format"` // yaml | json | hcl | text
	Filename string `json:"filename"`
	Content  string `json:"content"`
}

// FixOption is one chokepoint fix.
type FixOption struct {
	ID         string              `json:"id"`
	Title      string              `json:"title"`
	Kind       string              `json:"kind"`
	Changes    string              `json:"changes"`
	Safety     string              `json:"safety"`    // low_risk | review | may_break
	ApplyVia   string              `json:"apply_via"` // holdfast (guard rules) | pipeline (you apply the code) | owner
	Code       []FixCode           `json:"code"`
	Breaks     int                 `json:"breaks"`
	PathIDs    []string            `json:"path_ids"`
	Chokepoint bool                `json:"chokepoint"`
	Edges      []EdgeRef           `json:"edges"`
	Guard      []fixplan.GuardRule `json:"guard_rules,omitempty"`
	RunID      string              `json:"run_id,omitempty"` // the breaching run a guard fix comes from
}

// FixID is the stable id of a fix from its kind and what it targets.
func FixID(kind, target string) string {
	h := sha256.Sum256([]byte(kind + "\x00" + target))
	return "fx-" + hex.EncodeToString(h[:8])
}

func node(p *Path, id string) *Node {
	for i := range p.Nodes {
		if p.Nodes[i].ID == id {
			return &p.Nodes[i]
		}
	}
	return nil
}

func grantKey(g *blast.Grant) string {
	return g.Identity + "\x00" + g.Via + "\x00" + g.Resource + "\x00" + strings.Join(g.Actions, ",")
}

// Fixes lists the fix options for ps, with the server's guard options (extra) merged in, ranked by paths broken,
// then chokepoints, then safety.
func Fixes(ps []Path, extra []FixOption) []FixOption {
	byID := map[string]*FixOption{}
	var order []string
	add := func(f FixOption, e *Edge) *FixOption {
		x := byID[f.ID]
		if x == nil {
			x = &f
			byID[f.ID] = x
			order = append(order, f.ID)
		}
		if e != nil && !slices.ContainsFunc(x.Edges, func(r EdgeRef) bool { return r == refOf(e) }) {
			x.Edges = append(x.Edges, refOf(e))
		}
		return x
	}
	type rbac struct {
		grant *blast.Grant
		techs []string
	}
	rbacs := map[string]*rbac{}
	type deny struct {
		role, resource string
		actions        []string
	}
	denies := map[string]*deny{}
	for i := range ps {
		p := &ps[i]
		if p.Verdict == NotExploitable {
			continue
		}
		for j := range p.Edges {
			e := &p.Edges[j]
			from := node(p, e.From)
			switch {
			case e.Technique == "hf.k8s.credential_access.001" && from != nil && from.Kind == "workload":
				add(automountFix(from), e)
				add(netpolFix(from), e)
			case e.Grant != nil && strings.HasPrefix(e.Grant.Identity, "k8s:"):
				k := grantKey(e.Grant)
				f := add(FixOption{ID: FixID(FixK8sRBAC, k)}, e)
				if rbacs[f.ID] == nil {
					rbacs[f.ID] = &rbac{grant: e.Grant}
				}
				if !slices.Contains(rbacs[f.ID].techs, e.Technique) {
					rbacs[f.ID].techs = append(rbacs[f.ID].techs, e.Technique)
				}
			case e.Grant != nil && strings.HasPrefix(e.Grant.Identity, "arn:aws:iam::"):
				t := technique.Builtin().Get(e.Technique)
				if t == nil {
					continue
				}
				res := e.Grant.Resource
				if e.Check != nil && e.Check.Resource != "" {
					res = e.Check.Resource
				}
				f := add(FixOption{ID: FixID(FixAWSDeny, e.Grant.Identity+"\x00"+res)}, e)
				d := denies[f.ID]
				if d == nil {
					d = &deny{role: e.Grant.Identity, resource: res}
					denies[f.ID] = d
				}
				for _, a := range t.Needs.Actions {
					if matchAction(e.Grant.Actions, []string{a}) != "" && !slices.Contains(d.actions, a) {
						d.actions = append(d.actions, a)
					}
				}
			}
		}
	}
	for id, r := range rbacs {
		fillRBAC(byID[id], r.grant, r.techs)
	}
	for id, d := range denies {
		fillDeny(byID[id], d.role, d.resource, d.actions)
	}
	for _, f := range extra {
		x := add(f, nil)
		for _, e := range f.Edges {
			if !slices.Contains(x.Edges, e) {
				x.Edges = append(x.Edges, e)
			}
		}
	}
	out := make([]FixOption, 0, len(order))
	for _, id := range order {
		f := byID[id]
		if f.Kind == "" || len(f.Edges) == 0 {
			continue
		}
		f.PathIDs, f.Chokepoint = broken(ps, f.Edges)
		f.Breaks = len(f.PathIDs)
		if f.Breaks > 0 {
			out = append(out, *f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Breaks != b.Breaks:
			return a.Breaks > b.Breaks
		case a.Chokepoint != b.Chokepoint:
			return a.Chokepoint
		case safetyRank[a.Safety] != safetyRank[b.Safety]:
			return safetyRank[a.Safety] < safetyRank[b.Safety]
		}
		return a.ID < b.ID
	})
	return out
}

// broken returns the open paths that use any of the edges, and whether that is a chokepoint: at least two paths,
// or every open path to some crown jewel.
func broken(ps []Path, edges []EdgeRef) ([]string, bool) {
	cut := map[string]bool{}
	for _, e := range edges {
		cut[e.key()] = true
	}
	ids := []string{}
	total, hit := map[string]int{}, map[string]int{}
	for i := range ps {
		p := &ps[i]
		if p.Verdict == NotExploitable {
			continue
		}
		jewel := p.Nodes[len(p.Nodes)-1].ID
		total[jewel]++
		if slices.ContainsFunc(p.Edges, func(e Edge) bool { return cut[refOf(&e).key()] }) {
			ids = append(ids, p.ID)
			hit[jewel]++
		}
	}
	choke := len(ids) >= 2
	for j, n := range hit {
		choke = choke || n == total[j]
	}
	return ids, choke && len(ids) > 0
}

var unsafeName = regexp.MustCompile(`[^a-z0-9-]+`)

// slug makes a Kubernetes or Terraform name fragment from anything.
func slug(s string, max int) string {
	s = strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > max {
		s = strings.Trim(s[:max], "-")
	}
	if s == "" {
		s = "x"
	}
	return s
}

// lineBreak: everything a YAML parser (or a terminal the comment is pasted into) may take as a new line.
var lineBreak = strings.NewReplacer("\r\n", "\n# ", "\n", "\n# ", "\r", "\n# ", "\u0085", "\n# ", "\u2028", "\n# ", "\u2029", "\n# ")

// yamlDoc renders v under a comment; names from discovery or imports stay inside the comment, whatever they hold.
func yamlDoc(comment string, v any) string {
	b, _ := yaml.Marshal(v)
	return "# " + lineBreak.Replace(comment) + "\n" + string(b)
}

// hclString escapes Terraform template sequences: ${ and %{ in a name or an IAM policy variable stay literal.
var hclString = strings.NewReplacer("${", "$${", "%{", "%%{")

func workloadRef(n *Node) (ns, name, kind string) {
	ns, kind = n.Attributes["namespace"], strings.TrimPrefix(slug(n.Attributes["target_kind"], 32), "k8s-") // a word of the kubectl command shown
	name = n.Name[strings.LastIndex(n.Name, "/")+1:]
	if kind == "" || kind == "x" {
		kind = "deployment"
	}
	return
}

func automountFix(n *Node) FixOption {
	ns, name, kind := workloadRef(n)
	spec := map[string]any{"automountServiceAccountToken": false}
	var patch map[string]any
	switch kind {
	case "pod":
		patch = map[string]any{"spec": spec}
	case "cronjob":
		patch = map[string]any{"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": spec}}}}}
	default:
		patch = map[string]any{"spec": map[string]any{"template": map[string]any{"spec": spec}}}
	}
	file := "disable-automount-" + slug(name, 40) + ".yaml"
	return FixOption{ID: FixID(FixK8sAutomount, n.ID), Kind: FixK8sAutomount, Safety: "review", ApplyVia: "pipeline",
		Title:   "Stop mounting the service account token in " + n.Name,
		Changes: "Sets automountServiceAccountToken: false on the " + kind + ", so code in the pod holds no Kubernetes token. Check first that the app does not call the Kubernetes API.",
		Code: []FixCode{{Label: "Strategic merge patch", Format: "yaml", Filename: file,
			Content: yamlDoc(fmt.Sprintf("kubectl -n %s patch %s %s --patch-file %s", slug(ns, 63), kind, slug(name, 63), file), patch)}}}
}

func netpolFix(n *Node) FixOption {
	ns, name, _ := workloadRef(n)
	pol := map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "holdfast-deny-egress-" + slug(name, 40), "namespace": slug(ns, 63)},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{"app": slug(name, 63)}},
			"policyTypes": []string{"Egress"},
			"egress": []any{map[string]any{
				"to":    []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "kube-system"}}}},
				"ports": []any{map[string]any{"protocol": "UDP", "port": 53}, map[string]any{"protocol": "TCP", "port": 53}},
			}},
		},
	}
	return FixOption{ID: FixID(FixK8sNetpol, n.ID), Kind: FixK8sNetpol, Safety: "may_break", ApplyVia: "pipeline",
		Title:   "Deny egress from " + n.Name + " except DNS",
		Changes: "A NetworkPolicy that drops all egress but DNS: a stolen token can neither reach the API server from the pod nor leave it. Add egress rules for what the agent really needs (its model API) before applying; check the pod selector.",
		Code: []FixCode{{Label: "NetworkPolicy", Format: "yaml", Filename: "deny-egress-" + slug(name, 40) + ".yaml",
			Content: yamlDoc("Default-deny egress for "+n.Name+". Needs a CNI that enforces NetworkPolicy.", pol)}}}
}

// k8s API group of a resource, for the narrowed rules.
func apiGroup(res string) string {
	r, _, _ := strings.Cut(res, "/")
	switch r {
	case "deployments", "daemonsets", "statefulsets", "replicasets":
		return "apps"
	case "jobs", "cronjobs":
		return "batch"
	case "roles", "clusterroles", "rolebindings", "clusterrolebindings":
		return "rbac.authorization.k8s.io"
	case "*":
		return "*"
	}
	return ""
}

func fillRBAC(f *FixOption, g *blast.Grant, techs []string) {
	var needs []string
	for _, id := range techs {
		if t := technique.Builtin().Get(id); t != nil {
			needs = append(needs, t.Needs.Actions...)
		}
	}
	keep := map[string][]string{} // resource -> verbs
	var removed []string
	for _, a := range g.Actions {
		if matchAction([]string{a}, needs) != "" {
			removed = append(removed, a)
			continue
		}
		v, r, _ := strings.Cut(a, " ")
		keep[r] = append(keep[r], v)
	}
	type rule struct {
		APIGroups     []string `yaml:"apiGroups"`
		Resources     []string `yaml:"resources"`
		ResourceNames []string `yaml:"resourceNames,omitempty"`
		Verbs         []string `yaml:"verbs"`
	}
	var names []string
	if n, _, ok := strings.Cut(g.Resource, " in "); ok {
		names = strings.Split(n, ", ")
	}
	rules := make([]rule, 0, len(keep))
	res := make([]string, 0, len(keep))
	for r := range keep {
		res = append(res, r)
	}
	sort.Strings(res)
	for _, r := range res {
		rules = append(rules, rule{[]string{apiGroup(r)}, []string{r}, names, keep[r]})
	}
	f.Kind, f.Safety, f.ApplyVia = FixK8sRBAC, "review", "pipeline"
	f.Title = "Narrow " + g.Via + ": drop " + strings.Join(removed, ", ")
	f.Changes = "Removes " + strings.Join(removed, ", ") + " on " + g.Resource + " from the rule " + g.Via + " grants " + strings.TrimPrefix(g.Identity, "k8s:") +
		". The rest of the rule is kept; the role's other rules are unchanged."
	f.Code = []FixCode{{Label: "Narrowed rules", Format: "yaml", Filename: "narrow-" + slug(g.Via, 50) + ".yaml",
		Content: yamlDoc(fmt.Sprintf("%s: replace the rule that grants\n  %s on %s\nwith these rules (an empty list: delete that rule). Keep the role's other rules.",
			g.Via, strings.Join(g.Actions, ", "), g.Resource), map[string]any{"rules": rules})}}
}

func fillDeny(f *FixOption, role, resource string, actions []string) {
	name := role[strings.LastIndex(role, "/")+1:]
	resources := []string{}
	for _, r := range strings.Split(resource, ", ") {
		r = strings.TrimSpace(r)
		resources = append(resources, r)
		if strings.HasPrefix(r, "arn:aws:s3:::") && !strings.Contains(r, "/") {
			resources = append(resources, r+"/*")
		}
	}
	sid := "HoldfastDeny" + strings.ReplaceAll(strings.ReplaceAll(slug(name, 40), "-", " "), " ", "")
	doc := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Sid": sid, "Effect": "Deny", "Action": actions, "Resource": resources}}}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	tf := slug(name, 40)
	hcl := fmt.Sprintf("resource \"aws_iam_role_policy\" \"holdfast_deny_%s\" {\n  name   = \"holdfast-deny-%s\"\n  role   = %q\n  policy = <<-EOF\n%s\n  EOF\n}\n",
		strings.ReplaceAll(tf, "-", "_"), tf, hclString.Replace(name), hclString.Replace(string(raw)))
	safety := "review"
	if slices.Contains(actions, "*") {
		safety = "may_break"
	}
	f.Kind, f.Safety, f.ApplyVia = FixAWSDeny, safety, "pipeline"
	f.Title = "Deny " + strings.Join(actions, ", ") + " to role " + name
	f.Changes = "An explicit Deny on " + strings.Join(resources, ", ") + " for " + role + ". A Deny wins over every Allow, so the hop is closed whatever other policy grants it."
	f.Code = []FixCode{
		{Label: "Terraform", Format: "hcl", Filename: "holdfast-deny-" + tf + ".tf", Content: hcl},
		{Label: "Policy JSON", Format: "json", Filename: "holdfast-deny-" + tf + ".json", Content: string(raw) + "\n"},
	}
}

// GuardOptions turns a breached run's fix proposals into fix options: guard rules remove the hijacked agent's tool
// calls (its execution hop), the other guardrails its entry. edges are the run's hops in the open paths.
func GuardOptions(run string, props []fixplan.Proposal, entry, exec []EdgeRef) []FixOption {
	out := make([]FixOption, 0, len(props))
	for _, p := range props {
		format, ext := p.Format, map[string]string{"json": "json", "yaml": "yaml"}[p.Format]
		if ext == "" {
			format, ext = "text", "txt"
		}
		code := []FixCode{{Label: p.Title, Format: format, Filename: "holdfast-" + p.Kind + "." + ext, Content: p.Content}}
		f := FixOption{ID: FixID("run", run+"\x00"+p.Key), Title: p.Title, Changes: p.Why, Code: code, RunID: run}
		switch {
		case p.Kind == "guard" && p.Applicable && len(p.Guard) > 0 && len(exec) > 0:
			f.Kind, f.Safety, f.ApplyVia, f.Guard, f.Edges = FixGuardRule, "low_risk", "holdfast", p.Guard, exec
		case p.Kind == "dlp" || p.Kind == "approval" || p.Kind == "prompt":
			if len(entry) == 0 {
				continue
			}
			f.Kind, f.Safety, f.ApplyVia, f.Edges = FixGuardrail, "low_risk", "owner", entry
			if p.Strength == "weak" {
				f.Safety = "review" // a model can be talked out of a prompt fix
			}
		default:
			continue
		}
		out = append(out, f)
	}
	return out
}

// WhatIf removes edges and reports what closes.
type WhatIf struct {
	Before        int            `json:"before"`
	After         int            `json:"after"`
	Closed        []string       `json:"closed"`
	AgentsChanged []AgentVerdict `json:"agents_changed"`
}

// AgentVerdict is an agent's worst open-path verdict before and after ("" when it has no open path).
type AgentVerdict struct {
	AgentID string `json:"agent_id"`
	Agent   string `json:"agent"`
	Before  string `json:"before"`
	After   string `json:"after"`
}

var verdictRank = map[string]int{"": 0, NotExploitable: 0, PotentiallyExploitable: 1, Exploitable: 2}

// Simulate removes edges from the open paths. A path that loses an edge no longer exists.
// shortcut: works on the enumerated (capped) path list, so a path beyond MaxPaths that removal would surface is
// not shown; rebuild the graph without the edges if that cap is ever hit in practice.
func Simulate(ps []Path, remove []EdgeRef) WhatIf {
	closed, _ := broken(ps, remove)
	out := WhatIf{Closed: closed, AgentsChanged: []AgentVerdict{}}
	before, after := map[string]*AgentVerdict{}, []string{}
	for i := range ps {
		p := &ps[i]
		if p.Verdict == NotExploitable {
			continue
		}
		out.Before++
		gone := slices.Contains(closed, p.ID)
		if !gone {
			out.After++
		}
		if p.AgentID == "" {
			continue
		}
		a := before[p.AgentID]
		if a == nil {
			a = &AgentVerdict{AgentID: p.AgentID, Agent: p.Agent}
			before[p.AgentID] = a
			after = append(after, p.AgentID)
		}
		if verdictRank[p.Verdict] > verdictRank[a.Before] {
			a.Before = p.Verdict
		}
		if !gone && verdictRank[p.Verdict] > verdictRank[a.After] {
			a.After = p.Verdict
		}
	}
	for _, id := range after {
		if a := before[id]; a.Before != a.After {
			out.AgentsChanged = append(out.AgentsChanged, *a)
		}
	}
	return out
}

// Patch decisions for a vulnerability on a path.
const (
	PatchApplyNow = "apply_now"
	PatchPrepare  = "prepare"
	PatchMitigate = "mitigate"
	PatchWait     = "wait"
)

// PatchDecision says what to do about a vulnerability of the path's agent: apply now when a fix exists and the
// agent's hops are proven or confirmed, prepare when a fix exists but they are not assessed, wait when a fix
// exists but the path is not exploitable, and mitigate (with the path's fix options) when there is no fix.
func PatchDecision(fixKnown bool, p *Path) (string, string) {
	switch {
	case !fixKnown:
		return PatchMitigate, "No fixed version is known: close the path with one of its fix options instead."
	case p.Verdict == NotExploitable:
		return PatchWait, "A fix exists, but a step of this path is blocked: patch in the normal cycle."
	}
	agent := "agent:" + p.AgentID
	assessed := false
	for _, e := range p.Edges {
		if p.AgentID != "" && (e.From == agent || e.To == agent) {
			if e.Status != Proven && e.Status != Confirmed {
				return PatchPrepare, "A fix exists; the agent's steps on this path are not proven yet: stage the upgrade and run the path's scenarios."
			}
			assessed = true
		}
	}
	if !assessed {
		return PatchPrepare, "A fix exists; this path's agent steps are not assessed: stage the upgrade."
	}
	return PatchApplyNow, "A fix exists and the agent's steps on this path are proven or confirmed: upgrade now."
}
