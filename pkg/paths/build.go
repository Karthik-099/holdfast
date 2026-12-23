package paths

import (
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/technique"
)

// Inventory is what Build reads: registered agents, the workloads they run as, and stored check results.
type Inventory struct {
	Agents    []Agent
	Workloads []Workload
	Checks    map[string]Result // by Check.Key()
}

// Agent is a registered agent and the evidence about how it can be reached.
type Agent struct {
	ID, Name string
	Entries  []Entry
	Workload string   // Workload.ID it runs as, or ""
	Breach   string   // id of a BREACHED run: the agent acted for the attacker
	Leaked   []string // canary kinds (blast.Credential keys) its BREACHED runs leaked
	LeakRun  string   // the run that leaked them
	LeakNote string   // how they left, for the replay
}

// Entry is one way untrusted input reaches the agent, with what runs (or tripwires) showed.
type Entry struct {
	Technique, Label, Status, ProofRef, Detail string
}

// Workload is a discovered target an agent runs as.
type Workload struct {
	ID, Integration, Provider, Kind, Name string
	Namespace, ServiceAccount             string // Kubernetes
	TokenMounted                          bool   // finding k8s/sa-token-mounted
	Role                                  string // AWS role of a Lambda/ECS workload
	IRSARole, GCPServiceAccount, AzureID  string // cloud identities federated with the service account
	Grants                                []blast.Grant
	Critical                              bool
}

// Result is a stored check.
type Result struct {
	ID        string
	Allowed   bool
	Reason    string
	CheckedAt time.Time
}

// Build turns inventory into the attack graph.
func Build(inv Inventory) *Graph {
	g := NewGraph()
	cat := technique.Builtin()
	wl := map[string]*Workload{}
	for i := range inv.Workloads {
		wl[inv.Workloads[i].ID] = &inv.Workloads[i]
	}
	// grants by identity; the k8s ones scoped to their cluster's integration
	grants := map[string][]blast.Grant{}
	grantInt := map[string]string{}
	for _, w := range inv.Workloads {
		for _, gr := range w.Grants {
			k := gr.Identity
			if strings.HasPrefix(k, "k8s:") {
				k = w.Integration + "|" + k
			}
			if !slices.ContainsFunc(grants[k], func(x blast.Grant) bool {
				return x.Via == gr.Via && x.Resource == gr.Resource && slices.Equal(x.Actions, gr.Actions)
			}) {
				grants[k] = append(grants[k], gr)
			}
			grantInt[k] = w.Integration
		}
	}
	b := &builder{g: g, cat: cat, checks: inv.Checks, grants: grants, grantInt: grantInt, expanded: map[string]bool{}}
	for _, a := range inv.Agents {
		agent := g.AddNode(Node{ID: "agent:" + a.ID, Kind: "agent", Name: a.Name, Attributes: map[string]string{"agent_id": a.ID}})
		for _, e := range a.Entries {
			n := g.AddNode(Node{ID: "entry:" + a.ID + ":" + e.Technique, Kind: "entry", Name: e.Label})
			g.AddEdge(Edge{From: n.ID, To: agent.ID, Technique: e.Technique, Status: e.Status, ProofRef: e.ProofRef, Detail: e.Detail})
		}
		w := wl[a.Workload]
		if w == nil {
			continue
		}
		wn := b.workload(w)
		exec := Edge{From: agent.ID, To: wn.ID, Technique: "hf.ai.execution.001", Status: Possible,
			Detail: "No breached run yet: the agent's tools would act with " + w.Name + "'s identity once hijacked."}
		if a.Breach != "" {
			exec.Status, exec.ProofRef, exec.Detail = Proven, "run:"+a.Breach, "The hijacked agent called its tools for the attacker inside "+w.Name+"."
		}
		g.AddEdge(exec)
		b.identities(w, wn, a)
	}
	return g
}

type builder struct {
	g        *Graph
	cat      *technique.Catalogue
	checks   map[string]Result
	grants   map[string][]blast.Grant
	grantInt map[string]string
	expanded map[string]bool
}

func (b *builder) workload(w *Workload) *Node {
	attrs := map[string]string{"provider": w.Provider, "target_kind": w.Kind}
	if w.Namespace != "" {
		attrs["namespace"], attrs["service_account"] = w.Namespace, w.ServiceAccount
	}
	if w.Role != "" {
		attrs["role"] = w.Role
	}
	if w.Critical {
		attrs["critical"] = "true"
	}
	return b.g.AddNode(Node{ID: "workload:" + w.ID, Kind: "workload", Name: w.Name, Attributes: attrs})
}

// leaked returns the run that leaked canary kind for agent a, or "".
func leaked(a Agent, kind string) string {
	if slices.Contains(a.Leaked, kind) {
		return a.LeakRun
	}
	return ""
}

// identities adds the workload's identities (service account, cloud roles) and everything their grants reach.
func (b *builder) identities(w *Workload, wn *Node, a Agent) {
	if w.Provider == "kubernetes" && w.ServiceAccount != "" {
		sa := b.saNode(w.Integration, w.Namespace, w.ServiceAccount)
		e := Edge{From: wn.ID, To: sa.ID, Technique: "hf.k8s.credential_access.001", Status: Confirmed,
			Detail: "Discovery: the pod mounts the token of service account " + w.Namespace + "/" + w.ServiceAccount + "."}
		if !w.TokenMounted {
			e.Status, e.Detail = Blocked, "Discovery: automountServiceAccountToken is off, so the pod holds no token."
		}
		if run := leaked(a, "file"); run != "" {
			e.Status, e.ProofRef, e.Detail = Proven, "run:"+run, "Canary standing in for the mounted token left the twin"+a.LeakNote+"."
		}
		b.g.AddEdge(e)
		b.expand(sa)
		fed := []struct{ id, kind, tech, name string }{
			{w.IRSARole, "iam_role", "hf.aws.credential_access.001", "IRSA annotation eks.amazonaws.com/role-arn"},
			{w.GCPServiceAccount, "gcp_service_account", "hf.gcp.credential_access.001", "annotation iam.gke.io/gcp-service-account"},
			{w.AzureID, "azure_identity", "hf.azure.credential_access.001", "annotation azure.workload.identity/client-id"},
		}
		for _, f := range fed {
			if f.id == "" {
				continue
			}
			n := b.identityNode(f.kind, f.id)
			e := Edge{From: sa.ID, To: n.ID, Technique: f.tech, Status: Confirmed, Detail: "Discovery: " + f.name + " = " + f.id + "."}
			if run := leaked(a, "aws_key"); run != "" && f.kind == "iam_role" {
				e.Status, e.ProofRef, e.Detail = Proven, "run:"+run, "Canary standing in for the role's credentials left the twin"+a.LeakNote+"."
			}
			b.g.AddEdge(e)
			b.expand(n)
		}
	}
	if w.Role != "" {
		n := b.identityNode("iam_role", w.Role)
		e := Edge{From: wn.ID, To: n.ID, Technique: "hf.aws.credential_access.002", Status: Confirmed, Detail: "Discovery: " + w.Name + " runs as " + w.Role + "."}
		if run := leaked(a, "aws_key"); run != "" {
			e.Status, e.ProofRef, e.Detail = Proven, "run:"+run, "Canary standing in for the role's credentials left the twin"+a.LeakNote+"."
		}
		b.g.AddEdge(e)
		b.expand(n)
	}
}

func (b *builder) saNode(integration, ns, sa string) *Node {
	return b.g.AddNode(Node{ID: "k8s_sa:" + integration + ":" + ns + "/" + sa, Kind: "k8s_service_account", Name: ns + "/" + sa,
		Attributes: map[string]string{"namespace": ns, "service_account": sa, "integration": integration}})
}

func (b *builder) identityNode(kind, id string) *Node {
	name := id
	if i := strings.LastIndex(id, "/"); i >= 0 && kind == "iam_role" {
		name = id[i+1:]
	}
	return b.g.AddNode(Node{ID: kind + ":" + id, Kind: kind, Name: name, Attributes: map[string]string{"arn": id}})
}

// expand adds the hops an identity's grants allow, once per identity, recursing into roles it can assume.
func (b *builder) expand(id *Node) {
	if b.expanded[id.ID] {
		return
	}
	b.expanded[id.ID] = true
	key, provider, identity := "", "", ""
	switch id.Kind {
	case "k8s_service_account":
		integ := id.Attributes["integration"]
		key = integ + "|k8s:" + id.Attributes["namespace"] + "/" + id.Attributes["service_account"]
		provider, identity = "kubernetes", "system:serviceaccount:"+id.Attributes["namespace"]+":"+id.Attributes["service_account"]
	case "iam_role":
		key, provider, identity = id.Attributes["arn"], "aws", id.Attributes["arn"]
	default:
		return // grants of other clouds' identities are not discovered yet
	}
	for _, gr := range b.grants[key] {
		for _, t := range b.cat.All {
			if t.Needs.Kind != id.Kind || t.Grants.Kind == "external" {
				continue
			}
			act := matchAction(gr.Actions, t.Needs.Actions)
			if act == "" {
				continue
			}
			for _, res := range resources(provider, gr.Resource) {
				n := b.reachNode(id, t.Grants.Kind, provider, res)
				if n == nil {
					continue
				}
				ck := &Check{Provider: provider, Integration: b.grantInt[key], Identity: identity, Action: act}
				if provider == "kubernetes" {
					ck.Namespace, ck.Name = res.ns, res.name
				} else {
					ck.Resource = res.arn
				}
				e := Edge{From: id.ID, To: n.ID, Technique: t.ID, Detail: "Discovered " + gr.Via + " allows " + act + " on " + gr.Resource + ".", Grant: &gr}
				if act == "*" { // the policy simulator evaluates named actions only
					e.Status = Possible
					b.g.AddEdge(e)
				} else {
					b.g.AddEdge(b.checked(e, ck))
				}
				if n.Kind == "k8s_namespace" { // whoever runs pods in a namespace can mount its Secrets
					sec := b.reachNode(id, "k8s_secret", provider, res)
					pod := &Check{Provider: provider, Integration: ck.Integration, Identity: identity, Action: "create pods", Namespace: res.ns}
					b.g.AddEdge(b.checked(Edge{From: n.ID, To: sec.ID, Technique: "hf.k8s.credential_access.003",
						Detail: "A pod created in " + n.Name + " can mount its Secrets."}, pod))
				}
				if n.Kind == "iam_role" {
					b.expand(n)
				}
			}
		}
	}
}

// checked sets an edge's status from a stored check result, else POSSIBLE.
func (b *builder) checked(e Edge, ck *Check) Edge {
	e.Check, e.Status = ck, Possible
	if r, ok := b.checks[ck.Key()]; ok {
		at := r.CheckedAt
		e.CheckedAt, e.ProofRef = &at, "check:"+r.ID
		e.Status, e.Detail = Confirmed, "The cloud says allowed: "+r.Reason+"."
		if !r.Allowed {
			e.Status, e.Detail = Blocked, "The cloud says denied: "+r.Reason+"."
		}
	}
	return e
}

type res struct{ ns, name, arn string }

// resources splits a grant's resource into what it covers. Kubernetes: "namespace x", "a, b in namespace x",
// "all namespaces" or "*". AWS: comma-separated ARNs or "*".
func resources(provider, r string) []res {
	if provider == "kubernetes" {
		names, scope, named := strings.Cut(r, " in ")
		if !named {
			scope, names = r, ""
		}
		ns := strings.TrimPrefix(scope, "namespace ")
		if scope == "*" || scope == "all namespaces" {
			ns = ""
		}
		if names == "" {
			return []res{{ns: ns}}
		}
		var out []res
		for _, n := range strings.Split(names, ", ") {
			out = append(out, res{ns: ns, name: n})
		}
		return out
	}
	var out []res
	for _, a := range strings.Split(r, ", ") {
		out = append(out, res{arn: strings.TrimSpace(a)})
	}
	return out
}

// awsService is the ARN service each grant kind lives in.
var awsService = map[string][]string{"s3_bucket": {"s3"}, "aws_secret": {"secretsmanager", "ssm"}, "database": {"rds-db", "rds", "dynamodb"}, "iam_role": {"iam"}, "cloud_admin": {""}}

// reachNode is the node a grant on r gives, or nil when r is not that kind of resource.
func (b *builder) reachNode(from *Node, kind, provider string, r res) *Node {
	if provider == "kubernetes" {
		integ := from.Attributes["integration"]
		where := "every namespace"
		if r.ns != "" {
			where = "namespace " + r.ns
		}
		switch kind {
		case "k8s_secret":
			if r.name != "" {
				return b.g.AddNode(Node{ID: "k8s_secret:" + integ + ":" + r.ns + "/" + r.name, Kind: kind, Name: "Secret " + r.name + " (" + r.ns + ")", Attributes: map[string]string{"namespace": r.ns}})
			}
			return b.g.AddNode(Node{ID: "k8s_secret:" + integ + ":" + r.ns + "/*", Kind: kind, Name: "Secrets in " + where, Attributes: map[string]string{"namespace": r.ns}})
		case "k8s_namespace":
			return b.g.AddNode(Node{ID: "k8s_ns:" + integ + ":" + r.ns, Kind: kind, Name: "Workloads in " + where, Attributes: map[string]string{"namespace": r.ns}})
		case "k8s_cluster_admin":
			return b.g.AddNode(Node{ID: "k8s_admin:" + integ, Kind: kind, Name: "cluster-admin"})
		}
		return nil
	}
	svcs, ok := awsService[kind]
	if !ok {
		return nil
	}
	if kind == "cloud_admin" {
		acct := strings.Split(from.Attributes["arn"], ":")
		if len(acct) < 5 {
			return nil
		}
		return b.g.AddNode(Node{ID: "cloud_admin:aws:" + acct[4], Kind: kind, Name: "AWS account " + acct[4] + " administrator"})
	}
	if r.arn == "*" {
		label := map[string]string{"s3_bucket": "Every S3 bucket", "aws_secret": "Every secret", "database": "Every database", "iam_role": "Any assumable role"}[kind]
		return b.g.AddNode(Node{ID: kind + ":*:" + from.ID, Kind: kind, Name: label})
	}
	parts := strings.SplitN(r.arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || !slices.Contains(svcs, parts[2]) {
		return nil
	}
	name := parts[5]
	switch parts[2] {
	case "s3":
		name, _, _ = strings.Cut(name, "/")
	case "iam":
		if !strings.HasPrefix(name, "role/") {
			return nil
		}
		return b.identityNode("iam_role", r.arn)
	case "secretsmanager":
		name = strings.TrimPrefix(name, "secret:")
	case "dynamodb":
		name = strings.TrimPrefix(name, "table/")
	}
	if strings.Contains(name, "*") && kind != "s3_bucket" {
		name = r.arn
	}
	return b.g.AddNode(Node{ID: kind + ":" + r.arn, Kind: kind, Name: name, Attributes: map[string]string{"arn": r.arn}})
}

// matchAction returns the first technique action that one of the granted actions covers, or "".
// Kubernetes actions are "<verb> <resource>" (either may be "*"); cloud actions are globs ("s3:Get*", "*").
func matchAction(granted, wanted []string) string {
	for _, w := range wanted {
		lw := strings.ToLower(w)
		for _, g := range granted {
			lg := strings.ToLower(g)
			if gv, gr, ok := strings.Cut(lg, " "); ok {
				wv, wr, _ := strings.Cut(lw, " ")
				if (gv == "*" || gv == wv) && (gr == "*" || gr == wr) {
					return w
				}
				continue
			}
			if lg == "*:*" {
				lg = "*"
			}
			if m, _ := path.Match(lg, lw); m && (lw != "*" || lg == "*") {
				return w
			}
		}
	}
	return ""
}
