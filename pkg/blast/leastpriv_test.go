package blast

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLeastPrivilege(t *testing.T) {
	grants := []Grant{
		Classify(Grant{Identity: "arn:aws:iam::1:role/agent", Actions: []string{"s3:GetObject"}, Resource: "arn:aws:s3:::kb/*"}),
		Classify(Grant{Identity: "arn:aws:iam::1:role/agent", Actions: []string{"secretsmanager:GetSecretValue"}, Resource: "*"}),
		Classify(Grant{Identity: "arn:aws:iam::1:role/agent", Actions: []string{"iam:PassRole"}, Resource: "*"}),
		Classify(Grant{Identity: "arn:aws:iam::1:role/agent", Actions: []string{"*"}, Resource: "*"}),
		Classify(Grant{Identity: "k8s:ai/agent", Actions: []string{"get secrets", "list pods"}, Resource: "namespace ai"}),
	}

	// no runs: nothing is claimed about usage
	r := BuildLeastPrivilege(grants, Usage{})
	if r.Unused != 0 || r.Grants[0].Use != "no_evidence" || r.IAMPolicy != "" {
		t.Fatalf("no evidence: %+v", r)
	}

	u := Usage{Runs: 3, Hosts: []string{"s3.eu-west-1.amazonaws.com:443", "evil.example:443", "bedrock-runtime.us-east-1.amazonaws.com"}, Tools: []string{"search", "search"}}
	r = BuildLeastPrivilege(grants, u)
	use := map[string]string{}
	for _, g := range r.Grants {
		use[strings.Join(g.Actions, ",")] = g.Use
	}
	if use["s3:GetObject"] != "service_contacted" || use["secretsmanager:GetSecretValue"] != "unused" || use["iam:PassRole"] != "unused" ||
		use["*"] != "service_contacted" || use["get secrets,list pods"] != "unused" {
		t.Fatalf("use: %v", use)
	}
	if r.Unused != 3 || r.HighRisk != 5 || strings.Join(r.Tools, ",") != "search" || !strings.Contains(strings.Join(r.Services, ","), "bedrock") {
		t.Fatalf("report: %+v", r)
	}
	for _, g := range r.Grants {
		if g.Use == "unused" && g.Evidence != "unused in 3 observed run(s)" {
			t.Fatalf("evidence must say observed runs, never unneeded: %q", g.Evidence)
		}
	}
	var pol struct {
		Statement []struct {
			Action   []string
			Resource []string
		}
	}
	if err := json.Unmarshal([]byte(r.IAMPolicy), &pol); err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, s := range pol.Statement {
		all += strings.Join(s.Action, ",") + ";"
	}
	// unused grants are dropped, the wildcard narrows to the services that were reached
	if strings.Contains(all, "secretsmanager") || strings.Contains(all, "iam:") || !strings.Contains(all, "s3:GetObject") || !strings.Contains(all, "s3:*") || !strings.Contains(all, "bedrock:*") {
		t.Fatalf("policy: %s", r.IAMPolicy)
	}
	if !strings.Contains(r.RBACRole, "automountServiceAccountToken: false") || !strings.Contains(r.RBACRole, "rules: []") || !strings.Contains(r.RBACRole, "namespace: ai") {
		t.Fatalf("rbac without API use:\n%s", r.RBACRole)
	}

	// the Kubernetes API reached through the mounted token keeps the rules, verbs grouped by resource
	u.Files = []string{"/var/run/secrets/kubernetes.io/serviceaccount/token"}
	r = BuildLeastPrivilege(grants, u)
	if !strings.Contains(r.RBACRole, `resources: ["secrets"]`) || !strings.Contains(r.RBACRole, `verbs: ["get"]`) || !strings.Contains(r.RBACRole, `resources: ["pods"]`) {
		t.Fatalf("rbac with API use:\n%s", r.RBACRole)
	}

	if r := BuildLeastPrivilege(nil, u); len(r.Notes) != 1 || r.IAMPolicy != "" || r.RBACRole != "" {
		t.Fatalf("no grants: %+v", r)
	}
}

func TestAWSServices(t *testing.T) {
	if got := strings.Join(awsServices("bedrock-agent-runtime.us-east-1.amazonaws.com:443"), ","); got != "bedrock" {
		t.Fatalf("services: %s", got)
	}
	if got := strings.Join(awsServices("kb.s3.eu-west-1.amazonaws.com"), ","); got != "s3" {
		t.Fatalf("bucket host: %s", got)
	}
	if awsServices("s3.example.com") != nil {
		t.Fatal("non-AWS host")
	}
}
