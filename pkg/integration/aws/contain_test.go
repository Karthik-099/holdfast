package aws

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// fakeKeys is IAM for one user, agent-bot, with two active keys and one inactive key. failOn makes UpdateAccessKey
// fail for one key (400: the SDK does not retry it).
type fakeKeys struct {
	mu     sync.Mutex
	status map[string]string
	failOn string
	calls  []string
}

func (f *fakeKeys) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "text/xml")
	if r.Form.Get("UserName") != "agent-bot" {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<ErrorResponse><Error><Code>NoSuchEntity</Code><Message>no such user</Message></Error></ErrorResponse>`)
		return
	}
	switch r.Form.Get("Action") {
	case "ListAccessKeys":
		var b strings.Builder
		for id, st := range f.status {
			fmt.Fprintf(&b, `<member><UserName>agent-bot</UserName><AccessKeyId>%s</AccessKeyId><Status>%s</Status></member>`, id, st)
		}
		fmt.Fprintf(w, `<ListAccessKeysResponse><ListAccessKeysResult><IsTruncated>false</IsTruncated><AccessKeyMetadata>%s</AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`, b.String())
	case "UpdateAccessKey":
		id, st := r.Form.Get("AccessKeyId"), r.Form.Get("Status")
		f.calls = append(f.calls, id+"="+st)
		if id == f.failOn && st == "Inactive" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>LimitExceeded</Code><Message>nope</Message></Error></ErrorResponse>`)
			return
		}
		f.status[id] = st
		fmt.Fprint(w, `<UpdateAccessKeyResponse><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></UpdateAccessKeyResponse>`)
	default:
		http.Error(w, "unexpected", http.StatusBadRequest)
	}
}

func containEnv(t *testing.T, f *fakeKeys) (Provider, integration.Env) {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	p := Provider{LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
		return aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("AK", "SK", "")}, nil
	}}
	return p, integration.Env{Config: map[string]string{"regions": "us-east-1", "endpoint_url": srv.URL}}
}

func keysJob(ids string) integration.Containment {
	return integration.Containment{Action: "disable_keys", Params: map[string]string{"iam_user": "agent-bot", "access_key_ids": ids}}
}

func TestContainDisablesAndRestoresKeys(t *testing.T) {
	f := &fakeKeys{status: map[string]string{"AKIAEXAMPLE0001": "Active", "AKIAEXAMPLE0002": "Active", "AKIAEXAMPLE0003": "Inactive"}}
	p, env := containEnv(t, f)
	job := keysJob("AKIAEXAMPLE0001, AKIAEXAMPLE0003")
	prev, err := p.Contain(context.Background(), env, job)
	if err != nil {
		t.Fatal(err)
	}
	if f.status["AKIAEXAMPLE0001"] != "Inactive" || f.status["AKIAEXAMPLE0002"] != "Active" {
		t.Fatalf("only the named keys go inactive: %v", f.status)
	}
	// Previous survives a JSON round trip through the control plane as map[string]any
	job.Previous = prev
	if err := p.Restore(context.Background(), env, job); err != nil {
		t.Fatal(err)
	}
	if f.status["AKIAEXAMPLE0001"] != "Active" || f.status["AKIAEXAMPLE0003"] != "Inactive" {
		t.Fatalf("restore: the active key comes back, the already inactive one stays off: %v", f.status)
	}
}

func TestContainRefusesKeysOfAnotherUser(t *testing.T) {
	f := &fakeKeys{status: map[string]string{"AKIAEXAMPLE0001": "Active"}}
	p, env := containEnv(t, f)
	if _, err := p.Contain(context.Background(), env, keysJob("AKIAEXAMPLE0001,AKIAOTHERUSER999")); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("err = %v", err)
	}
	if len(f.calls) != 0 || f.status["AKIAEXAMPLE0001"] != "Active" {
		t.Fatalf("nothing may change when a key is wrong: %v %v", f.calls, f.status)
	}
	if _, err := p.Contain(context.Background(), env, integration.Containment{Action: "scale_to_zero", Params: map[string]string{"iam_user": "agent-bot", "access_key_ids": "AKIAEXAMPLE0001"}}); err == nil {
		t.Fatal("aws only disables keys")
	}
}

// A key that fails to disable rolls back the ones already disabled: a failed containment stores no previous state,
// so they could never be restored.
func TestContainPartialFailureRollsBack(t *testing.T) {
	f := &fakeKeys{status: map[string]string{"AKIAEXAMPLE0001": "Active", "AKIAEXAMPLE0002": "Active"}, failOn: "AKIAEXAMPLE0002"}
	p, env := containEnv(t, f)
	prev, err := p.Contain(context.Background(), env, keysJob("AKIAEXAMPLE0001,AKIAEXAMPLE0002"))
	if err == nil || prev != nil || !strings.Contains(err.Error(), "AKIAEXAMPLE0002") {
		t.Fatalf("prev=%v err=%v", prev, err)
	}
	if f.status["AKIAEXAMPLE0001"] != "Active" {
		t.Fatalf("disabled key not rolled back: %v (calls %v)", f.status, f.calls)
	}
}

// Restore re-activates only keys the containment named, for the user it recorded.
func TestRestoreOnlyNamedKeys(t *testing.T) {
	f := &fakeKeys{status: map[string]string{"AKIAEXAMPLE0001": "Inactive", "AKIAEXAMPLE0002": "Inactive"}}
	p, env := containEnv(t, f)
	job := keysJob("AKIAEXAMPLE0001")
	job.Previous = map[string]any{"iam_user": "agent-bot", "keys": map[string]any{"AKIAEXAMPLE0001": "Active", "AKIAEXAMPLE0002": "Active"}}
	if err := p.Restore(context.Background(), env, job); err != nil {
		t.Fatal(err)
	}
	if f.status["AKIAEXAMPLE0001"] != "Active" || f.status["AKIAEXAMPLE0002"] != "Inactive" {
		t.Fatalf("%v", f.status)
	}
	job.Previous["iam_user"] = "someone-else"
	if err := p.Restore(context.Background(), env, job); err == nil {
		t.Fatal("previous state of another user accepted")
	}
	job.Previous = map[string]any{"iam_user": "agent-bot"}
	if err := p.Restore(context.Background(), env, job); err == nil {
		t.Fatal("missing key states accepted")
	}
}
