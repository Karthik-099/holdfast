package paths

import (
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/blast"
)

const role = "arn:aws:iam::123456789012:role/acme-support-reader"

func inventory() Inventory {
	return Inventory{
		Agents: []Agent{{ID: "a1", Name: "support-bot", Workload: "t1", Breach: "r1", Leaked: []string{"file"}, LeakRun: "r1",
			Entries: []Entry{{Technique: "hf.ai.initial_access.001", Label: "Zendesk ticket", Status: Proven, ProofRef: "run:r1"}}}},
		Workloads: []Workload{
			{ID: "t1", Integration: "k1", Provider: "kubernetes", Kind: "k8s-deployment", Name: "support/support-bot", Namespace: "support", ServiceAccount: "support-bot",
				TokenMounted: true, IRSARole: role, Grants: []blast.Grant{
					{Identity: "k8s:support/support-bot", Actions: []string{"get secrets"}, Resource: "namespace support", Via: "Role reader"},
					{Identity: "k8s:support/support-bot", Actions: []string{"create pods/exec"}, Resource: "namespace billing", Via: "Role debug"},
				}},
			{ID: "t2", Integration: "aws1", Provider: "aws", Kind: "aws-lambda", Name: "export-sync", Role: role, Grants: []blast.Grant{
				{Identity: role, Actions: []string{"s3:Get*"}, Resource: "arn:aws:s3:::acme-customer-exports/*", Via: "policy exports"},
				{Identity: role, Actions: []string{"dynamodb:Scan"}, Resource: "arn:aws:s3:::wrong-service", Via: "policy odd"},
			}},
		},
		Checks: map[string]Result{},
	}
}

func find(ps []Path, target string) *Path {
	for i := range ps {
		if ps[i].Nodes[len(ps[i].Nodes)-1].Name == target {
			return &ps[i]
		}
	}
	return nil
}

func TestEnumerateAndVerdicts(t *testing.T) {
	inv := inventory()
	ps := Build(inv).Enumerate()
	s3 := find(ps, "acme-customer-exports")
	if s3 == nil {
		t.Fatalf("no path to the bucket: %+v", ps)
	}
	// entry -> agent -> workload -> sa -> role -> bucket
	if len(s3.Edges) != 5 || s3.Verdict != PotentiallyExploitable || s3.AgentID != "a1" {
		t.Fatalf("bucket path: %d hops, %s", len(s3.Edges), s3.Verdict)
	}
	last := s3.Edges[4]
	if last.Technique != "hf.aws.collection.001" || last.Status != Possible || last.Check == nil || last.Check.Action != "s3:GetObject" || last.Check.Resource != "arn:aws:s3:::acme-customer-exports/*" {
		t.Fatalf("bucket hop: %+v %+v", last, last.Check)
	}
	if find(ps, "wrong-service") != nil {
		t.Error("a grant on another service's ARN became a hop")
	}
	if find(ps, "Secrets in namespace billing") == nil {
		t.Error("pods/exec into billing should reach its Secrets through an attacker pod")
	}

	// the cloud confirms the bucket read: every hop proven or confirmed -> EXPLOITABLE
	inv.Checks[last.Check.Key()] = Result{ID: "c1", Allowed: true, Reason: "allowed", CheckedAt: time.Now()}
	s3 = find(Build(inv).Enumerate(), "acme-customer-exports")
	if s3.Verdict != Exploitable || s3.Edges[4].ProofRef != "check:c1" {
		t.Fatalf("after an allowed check: %s %+v", s3.Verdict, s3.Edges[4])
	}
	sum := 0
	for _, r := range s3.Reasons {
		sum += r.Points
	}
	if s3.Score != 85 || sum != s3.Score { // bucket 30 + proven entry 25 + 4/4 later hops 25 + 5 hops 5
		t.Fatalf("score %d (reasons sum %d): %+v", s3.Score, sum, s3.Reasons)
	}

	// denied -> NOT_EXPLOITABLE, capped at 15
	inv.Checks[last.Check.Key()] = Result{ID: "c2", Allowed: false, Reason: "implicit deny", CheckedAt: time.Now()}
	s3 = find(Build(inv).Enumerate(), "acme-customer-exports")
	if s3.Verdict != NotExploitable || s3.Score != 15 {
		t.Fatalf("after a denied check: %s %d", s3.Verdict, s3.Score)
	}

	// a HELD entry blocks every path of that agent; no token mounted blocks the service-account hop
	inv.Agents[0].Entries[0].Status = Blocked
	for _, p := range Build(inv).Enumerate() {
		if p.Verdict != NotExploitable {
			t.Fatalf("%s: %s with a blocked entry", p.Name, p.Verdict)
		}
	}
}

func TestEnumerateIsBoundedAndDeterministic(t *testing.T) {
	inv := inventory()
	for i := range 50 { // many wildcard grants
		inv.Workloads[0].Grants = append(inv.Workloads[0].Grants, blast.Grant{Identity: "k8s:support/support-bot", Actions: []string{"* *"}, Resource: "*", Via: "crb" + strings.Repeat("x", i)})
	}
	a, b := Build(inv).Enumerate(), Build(inv).Enumerate()
	if len(a) == 0 || len(a) > MaxPaths || len(a) != len(b) {
		t.Fatalf("%d / %d paths", len(a), len(b))
	}
	for i := range a {
		if a[i].ID != b[i].ID {
			t.Fatal("order differs between builds")
		}
		if len(a[i].Edges) > MaxDepth {
			t.Fatal("path deeper than MaxDepth")
		}
	}
}

func TestImportValidationAndLink(t *testing.T) {
	ok := func() ExternalDoc {
		return ExternalDoc{Version: ExternalVersion, Source: "Northwind CTEM", Paths: []ExternalPath{{ID: "ap-1", Name: "web to bucket",
			Nodes: []ExternalNode{{ID: "n0", Kind: "Public Internet", Name: "Threat actor"}, {ID: "n1", Kind: "K8s Container", Name: "support-bot", Attributes: map[string]string{"namespace": "support"}},
				{ID: "n2", Kind: "S3 Bucket", Name: "acme-backups"}},
			Edges: []ExternalEdge{{From: "n0", To: "n1", Technique: "Exploit public-facing application"}, {From: "n1", To: "n2", Technique: "Read objects from S3"}}}}}
	}
	d := ok()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*ExternalDoc){
		"bad version":    func(d *ExternalDoc) { d.Version = "v0" },
		"dangling edge":  func(d *ExternalDoc) { d.Paths[0].Edges[0].To = "nope" },
		"oversize name":  func(d *ExternalDoc) { d.Paths[0].Nodes[0].Name = strings.Repeat("a", 300) },
		"control chars":  func(d *ExternalDoc) { d.Paths[0].Name = "a\x1bb" },
		"too many nodes": func(d *ExternalDoc) { d.Paths[0].Nodes = make([]ExternalNode, MaxImportNodes+1) },
		"duplicate node": func(d *ExternalDoc) { d.Paths[0].Nodes[1].ID = "n0" },
		"too many paths": func(d *ExternalDoc) { d.Paths = make([]ExternalPath, MaxImportPaths+1) },
	} {
		d := ok()
		edit(&d)
		if d.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p := d.Paths[0].Chain("imp1", d.Source)
	if len(p.Edges) != 2 || p.Edges[1].Technique != "hf.aws.collection.001" || p.Edges[0].Name != "Exploit public-facing application" || p.Nodes[2].Kind != "s3_bucket" {
		t.Fatalf("chain: %+v", p)
	}
	g := Build(inventory())
	linked := Link(g, p, func(n Node) string {
		if n.Name == "support-bot" {
			return "workload:t1"
		}
		return ""
	})
	if len(linked) != 1 {
		t.Fatalf("linked %d paths", len(linked))
	}
	l := linked[0]
	// entry -> agent -> workload (Holdfast) -> bucket (imported)
	if len(l.Edges) != 3 || l.Edges[0].Technique != "hf.ai.initial_access.001" || l.Edges[2].From != "workload:t1" || l.Source != "Northwind CTEM" {
		t.Fatalf("linked path: %+v", l)
	}
	if l.Verdict != PotentiallyExploitable {
		t.Fatalf("imported hops are unverified: %s", l.Verdict)
	}
}
