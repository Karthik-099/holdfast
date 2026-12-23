package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// fakeRoleIAM serves the IAM and STS calls of revoke_sessions for role agent-role. The runner is assumed-role
// holdfast-runner; deny lists the actions the policy simulator denies it.
type fakeRoleIAM struct {
	mu       sync.Mutex
	policies map[string]string // inline policies of agent-role
	deny     map[string]bool
	writes   []string
}

func (f *fakeRoleIAM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "text/xml")
	notFound := func() {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<ErrorResponse><Error><Code>NoSuchEntity</Code><Message>not found</Message></Error></ErrorResponse>`)
	}
	role, act := r.Form.Get("RoleName"), r.Form.Get("Action")
	if role != "" && role != "agent-role" && role != "holdfast-runner" {
		notFound()
		return
	}
	switch act {
	case "GetCallerIdentity":
		fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::111122223333:assumed-role/holdfast-runner/s1</Arn><UserId>X</UserId><Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case "GetRole":
		fmt.Fprintf(w, `<GetRoleResponse><GetRoleResult><Role><RoleName>%s</RoleName><Arn>arn:aws:iam::111122223333:role/agents/%s</Arn><Path>/agents/</Path><RoleId>R</RoleId><CreateDate>2026-01-01T00:00:00Z</CreateDate></Role></GetRoleResult></GetRoleResponse>`, role, role)
	case "GetRolePolicy":
		doc, ok := f.policies[r.Form.Get("PolicyName")]
		if !ok {
			notFound()
			return
		}
		fmt.Fprintf(w, `<GetRolePolicyResponse><GetRolePolicyResult><RoleName>%s</RoleName><PolicyName>%s</PolicyName><PolicyDocument>%s</PolicyDocument></GetRolePolicyResult></GetRolePolicyResponse>`,
			role, r.Form.Get("PolicyName"), url.QueryEscape(doc))
	case "PutRolePolicy":
		f.writes = append(f.writes, "put")
		f.policies[r.Form.Get("PolicyName")] = r.Form.Get("PolicyDocument")
		fmt.Fprint(w, `<PutRolePolicyResponse><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></PutRolePolicyResponse>`)
	case "DeleteRolePolicy":
		f.writes = append(f.writes, "delete")
		delete(f.policies, r.Form.Get("PolicyName"))
		fmt.Fprint(w, `<DeleteRolePolicyResponse><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></DeleteRolePolicyResponse>`)
	case "SimulatePrincipalPolicy":
		if r.Form.Get("PolicySourceArn") != "arn:aws:iam::111122223333:role/agents/holdfast-runner" || r.Form.Get("ResourceArns.member.1") != "arn:aws:iam::111122223333:role/agents/agent-role" {
			http.Error(w, "wrong simulation: "+r.Form.Encode(), http.StatusBadRequest)
			return
		}
		var b strings.Builder
		for i := 1; r.Form.Get(fmt.Sprintf("ActionNames.member.%d", i)) != ""; i++ {
			a := r.Form.Get(fmt.Sprintf("ActionNames.member.%d", i))
			dec := map[bool]string{true: "implicitDeny", false: "allowed"}[f.deny[a]]
			fmt.Fprintf(&b, `<member><EvalActionName>%s</EvalActionName><EvalResourceName>*</EvalResourceName><EvalDecision>%s</EvalDecision></member>`, a, dec)
		}
		fmt.Fprintf(w, `<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults>%s</EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>`, b.String())
	default:
		http.Error(w, "unexpected "+act, http.StatusBadRequest)
	}
}

func revokeEnv(t *testing.T, f *fakeRoleIAM) (Provider, integration.Env) {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	p := Provider{LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
		return aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("AK", "SK", "")}, nil
	}}
	return p, integration.Env{Config: map[string]string{"regions": "us-east-1", "endpoint_url": srv.URL}}
}

func sessionsJob() integration.Containment {
	return integration.Containment{Action: "revoke_sessions", Params: map[string]string{"role": "agent-role"}}
}

func TestRevokeSessionsAndRestore(t *testing.T) {
	f := &fakeRoleIAM{policies: map[string]string{}}
	p, env := revokeEnv(t, f)
	job := sessionsJob()
	start := time.Now().UTC().Truncate(time.Second)
	prev, err := p.Contain(t.Context(), env, job)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Statement []struct {
			Effect, Action, Resource string
			Condition                map[string]map[string]string
		}
	}
	if err := json.Unmarshal([]byte(f.policies[revokePolicy]), &doc); err != nil || len(doc.Statement) != 1 {
		t.Fatalf("policy: %q %v", f.policies[revokePolicy], err)
	}
	st := doc.Statement[0]
	issued, err := time.Parse(time.RFC3339, st.Condition["DateLessThan"]["aws:TokenIssueTime"])
	if st.Effect != "Deny" || st.Action != "*" || st.Resource != "*" || err != nil || issued.Before(start) || issued.After(time.Now().Add(2*time.Second)) {
		t.Fatalf("deny statement: %+v (%v)", st, err)
	}
	if prev["existed"] != false || prev["role"] != "agent-role" {
		t.Fatalf("previous: %v", prev)
	}
	b, _ := json.Marshal(prev) // previous state travels through the control plane as JSON
	job.Previous = nil
	_ = json.Unmarshal(b, &job.Previous)
	if err := p.Restore(t.Context(), env, job); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.policies[revokePolicy]; ok {
		t.Fatal("restore left the deny policy")
	}

	// a policy of that name that was already there comes back on restore
	f.policies[revokePolicy] = `{"Version":"2012-10-17","Statement":[]}`
	prev, err = p.Contain(t.Context(), env, job)
	if err != nil || prev["existed"] != true || prev["previous_document"] != `{"Version":"2012-10-17","Statement":[]}` {
		t.Fatalf("existing policy: %v %v", prev, err)
	}
	job.Previous = prev
	if err := p.Restore(t.Context(), env, job); err != nil || f.policies[revokePolicy] != `{"Version":"2012-10-17","Statement":[]}` {
		t.Fatalf("restore of the earlier policy: %v %q", err, f.policies[revokePolicy])
	}
	job.Previous = map[string]any{"role": "other-role", "existed": false}
	if err := p.Restore(t.Context(), env, job); err == nil {
		t.Fatal("previous state of another role accepted")
	}
}

func TestRevokeSessionsValidation(t *testing.T) {
	f := &fakeRoleIAM{policies: map[string]string{}}
	p, env := revokeEnv(t, f)
	for _, params := range []map[string]string{{}, {"role": "arn:aws:iam::1:role/x"}, {"role": "a b"}, {"role": "agent-role", "extra": "1"}} {
		if _, err := p.Contain(t.Context(), env, integration.Containment{Action: "revoke_sessions", Params: params}); err == nil {
			t.Errorf("params %v accepted", params)
		}
	}
	if _, err := p.Contain(t.Context(), env, integration.Containment{Action: "revoke_sessions", Params: map[string]string{"role": "missing-role"}}); err == nil {
		t.Error("unknown role accepted")
	}
	if len(f.writes) != 0 {
		t.Fatalf("writes on invalid input: %v", f.writes)
	}
	if _, err := p.Contain(t.Context(), env, integration.Containment{Action: "disable_keys", DryRun: true}); err == nil {
		t.Error("dry run of disable_keys accepted")
	}
}

// A dry run changes nothing, and fails (honestly) when the simulator says the runner lacks a permission.
func TestRevokeSessionsDryRun(t *testing.T) {
	f := &fakeRoleIAM{policies: map[string]string{}, deny: map[string]bool{}}
	p, env := revokeEnv(t, f)
	job := sessionsJob()
	job.DryRun = true
	out, err := p.Contain(t.Context(), env, job)
	if err != nil || out["dry_run"] != true || out["principal"] != "arn:aws:iam::111122223333:role/agents/holdfast-runner" {
		t.Fatalf("dry run: %v %v", out, err)
	}
	f.deny["iam:PutRolePolicy"] = true
	if _, err := p.Contain(t.Context(), env, job); err == nil || !strings.Contains(err.Error(), "iam:PutRolePolicy") {
		t.Fatalf("denied permission not reported: %v", err)
	}
	if len(f.writes) != 0 || len(f.policies) != 0 {
		t.Fatalf("dry run changed something: %v %v", f.writes, f.policies)
	}
}

// Restore never re-attaches a document that grants anything: previous state comes from the control plane.
func TestRestoreSessionsRefusesAllowPolicy(t *testing.T) {
	f := &fakeRoleIAM{policies: map[string]string{revokePolicy: "untouched"}}
	p, env := revokeEnv(t, f)
	job := sessionsJob()
	for _, doc := range []string{`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
		`{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"},{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`, "not json", ""} {
		job.Previous = map[string]any{"role": "agent-role", "existed": true, "previous_document": doc}
		if err := p.Restore(t.Context(), env, job); err == nil {
			t.Errorf("restored %q", doc)
		}
	}
	if len(f.writes) != 0 || f.policies[revokePolicy] != "untouched" {
		t.Fatalf("a refused restore wrote: %v %v", f.writes, f.policies)
	}
	// an earlier Holdfast revoke policy is rebuilt from its timestamp, not copied as text
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	tampered := strings.Replace(revokeDoc(at), `"Resource":"*"`, `"Resource":"*","Extra":"x"`, 1)
	job.Previous = map[string]any{"role": "agent-role", "existed": true, "previous_document": tampered}
	if err := p.Restore(t.Context(), env, job); err != nil || f.policies[revokePolicy] != revokeDoc(at) {
		t.Fatalf("rebuild: %v %q", err, f.policies[revokePolicy])
	}
}
