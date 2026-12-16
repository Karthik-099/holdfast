package aws

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// fake answers STS (query/XML), Lambda and Bedrock Agent (REST-JSON) and ECS (JSON 1.1) on one endpoint.
func fake(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	switch target := r.Header.Get("X-Amz-Target"); {
	case r.Form.Get("Action") == "GetCallerIdentity":
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::111122223333:assumed-role/hf/runner</Arn><UserId>x</UserId><Account>111122223333</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case strings.HasPrefix(r.URL.Path, "/2015-03-31/functions"):
		fmt.Fprint(w, `{"Functions":[
			{"FunctionName":"ticket-triage","FunctionArn":"arn:fn:1","Runtime":"python3.12","Environment":{"Variables":{"ANTHROPIC_API_KEY":"sk-ant-live"}}},
			{"FunctionName":"thumbnailer","FunctionArn":"arn:fn:2","Runtime":"nodejs20.x"}]}`)
	case r.URL.Path == "/agents/":
		fmt.Fprint(w, `{"agentSummaries":[
			{"agentId":"A1","agentName":"support","agentStatus":"PREPARED"},
			{"agentId":"A2","agentName":"billing","agentStatus":"PREPARED","guardrailConfiguration":{"guardrailIdentifier":"g-1","guardrailVersion":"1"}}]}`)
	case strings.HasSuffix(target, ".ListClusters"):
		fmt.Fprint(w, `{"clusterArns":["arn:cluster:1"]}`)
	case strings.HasSuffix(target, ".ListServices"):
		fmt.Fprint(w, `{"serviceArns":["arn:svc:agent","arn:svc:web"]}`)
	case strings.HasSuffix(target, ".DescribeServices"):
		fmt.Fprint(w, `{"services":[
			{"serviceName":"agent","serviceArn":"arn:svc:agent","taskDefinition":"td-agent","launchType":"FARGATE"},
			{"serviceName":"web","serviceArn":"arn:svc:web","taskDefinition":"td-web"}]}`)
	case strings.HasSuffix(target, ".DescribeTaskDefinition"):
		if strings.Contains(readBody(r), "td-agent") {
			fmt.Fprint(w, `{"taskDefinition":{"containerDefinitions":[{"name":"app","image":"ghcr.io/acme/langgraph-agent:1","privileged":true,
				"secrets":[{"name":"OPENAI_API_KEY","valueFrom":"arn:sm:1"}]}]}}`)
		} else {
			fmt.Fprint(w, `{"taskDefinition":{"containerDefinitions":[{"name":"nginx","image":"nginx:1"}]}}`)
		}
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path+" "+target, 400)
	}
}

func readBody(r *http.Request) string {
	b, _ := io.ReadAll(r.Body) // ParseForm leaves non-form (JSON) bodies unread
	return string(b)
}

func TestDiscover(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fake))
	defer srv.Close()
	rules, err := integration.LoadRules("../../../content/integrations/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := Provider{LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
		return aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("AK", "SK", "")}, nil
	}}
	env := integration.Env{Config: map[string]string{"regions": "us-east-1", "endpoint_url": srv.URL}, Rules: rules}
	res, _ := p.Test(context.Background(), env)
	if !res.OK || !strings.Contains(res.Message, "111122223333") {
		t.Fatalf("%+v", res)
	}
	targets, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tg := range targets {
		var fs []string
		for _, f := range tg.Findings {
			fs = append(fs, f.Rule)
		}
		got[tg.Kind+"/"+tg.Name] = strings.Join(fs, ",")
	}
	want := map[string]string{
		"aws-bedrock-agent/support": "aws/bedrock-no-guardrail",
		"aws-bedrock-agent/billing": "",
		"aws-lambda/ticket-triage":  "secret-in-plain-env",
		"aws-ecs-service/agent":     "aws/ecs-privileged",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}

	env.Config["services"] = "s3"
	if _, err := p.Discover(context.Background(), env); err == nil {
		t.Fatal("unknown service must be rejected")
	}
}
