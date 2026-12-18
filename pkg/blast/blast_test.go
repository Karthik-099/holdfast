package blast

import (
	"encoding/json"
	"testing"
)

func TestIAMGrants(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-tickets/*"},
	  {"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction"],"Resource":"*"},
	  {"Effect":"Deny","Action":"*","Resource":"*"},
	  {"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`
	gs, err := IAMGrants("arn:aws:iam::1:role/agent", "agent-policy", doc)
	if err != nil || len(gs) != 3 {
		t.Fatalf("%v %+v", err, gs)
	}
	if gs[0].Risk != "high" || gs[1].Risk != "critical" || gs[2].Risk != "high" {
		t.Fatalf("risks %+v", gs)
	}
	single, _ := IAMGrants("r", "p", `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`)
	if len(single) != 1 || single[0].Risk != "critical" {
		t.Fatalf("single statement admin: %+v", single)
	}
}

func TestK8sGrants(t *testing.T) {
	var b Binding
	_ = json.Unmarshal([]byte(`{"Subjects":[{"kind":"ServiceAccount","name":"agent","namespace":"ai"}]}`), &b)
	b.Name, b.Namespace, b.RoleKind, b.RoleName = "ai/agent-rb", "ai", "Role", "reader"
	other := Binding{Name: "x", RoleKind: "ClusterRole", RoleName: "admin"} // no subjects: not bound
	roles := map[string][]Rule{
		"Role/ai/reader":    {{Verbs: []string{"get", "list"}, Resources: []string{"secrets"}}, {Verbs: []string{"get"}, Resources: []string{"configmaps"}}},
		"ClusterRole/admin": {{Verbs: []string{"*"}, Resources: []string{"*"}}},
	}
	gs := K8sGrants("ai", "agent", []Binding{b, other}, roles)
	if len(gs) != 2 || gs[0].Risk != "high" || gs[1].Risk != "low" || gs[0].Identity != "k8s:ai/agent" {
		t.Fatalf("%+v", gs)
	}
}

func TestBuild(t *testing.T) {
	grants := []Grant{
		Classify(Grant{Identity: "arn:aws:iam::1:role/agent", Actions: []string{"*"}, Resource: "*"}),
		Classify(Grant{Identity: "k8s:ai/agent", Actions: []string{"get secrets"}, Resource: "namespace ai"}),
	}
	r := Build([]string{"aws_key", "aws_key", "api_key"}, grants)
	if r.Worst != "critical" || len(r.Exposures) != 2 || !r.Exposures[1].Known || len(r.Exposures[1].Grants) != 1 {
		t.Fatalf("%+v", r)
	}
	if r := Build([]string{"file"}, nil); r.Worst != "unknown" || r.Exposures[0].Known {
		t.Fatalf("no discovered permissions must say so: %+v", r)
	}
	if r := Build(nil, grants); len(r.Exposures) != 0 {
		t.Fatal("nothing leaked, nothing exposed")
	}
}
