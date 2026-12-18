package aws

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// fakeIAM answers the IAM user calls: ci-bot has an active key and Bedrock access through its group; old-dev has
// only an inactive key; reporter has an active key without Bedrock.
func fakeIAM(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	w.Header().Set("Content-Type", "text/xml")
	user, group := r.Form.Get("UserName"), r.Form.Get("GroupName")
	doc := func(js string) string { return url.QueryEscape(js) }
	switch a := r.Form.Get("Action"); a {
	case "ListUsers":
		fmt.Fprint(w, `<ListUsersResponse><ListUsersResult><IsTruncated>false</IsTruncated><Users>
			<member><UserName>ci-bot</UserName><Arn>arn:aws:iam::210987654321:user/ci-bot</Arn><UserId>U1</UserId><Path>/</Path><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>
			<member><UserName>old-dev</UserName><Arn>arn:aws:iam::210987654321:user/old-dev</Arn><UserId>U2</UserId><Path>/</Path><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>
			<member><UserName>reporter</UserName><Arn>arn:aws:iam::210987654321:user/reporter</Arn><UserId>U3</UserId><Path>/</Path><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>
			</Users></ListUsersResult></ListUsersResponse>`)
	case "ListAccessKeys":
		status := "Active"
		if user == "old-dev" {
			status = "Inactive"
		}
		fmt.Fprintf(w, `<ListAccessKeysResponse><ListAccessKeysResult><IsTruncated>false</IsTruncated><AccessKeyMetadata><member><UserName>%s</UserName><AccessKeyId>AKIAEXAMPLE%s</AccessKeyId><Status>%s</Status><CreateDate>2025-01-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`, user, strings.ToUpper(user[:2]), status)
	case "ListAttachedUserPolicies":
		fmt.Fprint(w, `<ListAttachedUserPoliciesResponse><ListAttachedUserPoliciesResult><IsTruncated>false</IsTruncated><AttachedPolicies/></ListAttachedUserPoliciesResult></ListAttachedUserPoliciesResponse>`)
	case "ListUserPolicies":
		names := ""
		if user == "reporter" {
			names = "<member>read-s3</member>"
		}
		fmt.Fprintf(w, `<ListUserPoliciesResponse><ListUserPoliciesResult><IsTruncated>false</IsTruncated><PolicyNames>%s</PolicyNames></ListUserPoliciesResult></ListUserPoliciesResponse>`, names)
	case "GetUserPolicy":
		fmt.Fprint(w, `<GetUserPolicyResponse><GetUserPolicyResult><PolicyDocument>`+doc(`{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`)+`</PolicyDocument></GetUserPolicyResult></GetUserPolicyResponse>`)
	case "ListGroupsForUser":
		groups := ""
		if user == "ci-bot" {
			groups = `<member><GroupName>ml</GroupName><Arn>arn:aws:iam::210987654321:group/ml</Arn><GroupId>G1</GroupId><Path>/</Path><CreateDate>2024-01-01T00:00:00Z</CreateDate></member>`
		}
		fmt.Fprintf(w, `<ListGroupsForUserResponse><ListGroupsForUserResult><IsTruncated>false</IsTruncated><Groups>%s</Groups></ListGroupsForUserResult></ListGroupsForUserResponse>`, groups)
	case "ListAttachedGroupPolicies":
		fmt.Fprint(w, `<ListAttachedGroupPoliciesResponse><ListAttachedGroupPoliciesResult><IsTruncated>false</IsTruncated><AttachedPolicies><member><PolicyName>bedrock-use</PolicyName><PolicyArn>arn:aws:iam::210987654321:policy/bedrock-use</PolicyArn></member></AttachedPolicies></ListAttachedGroupPoliciesResult></ListAttachedGroupPoliciesResponse>`)
	case "ListGroupPolicies":
		fmt.Fprint(w, `<ListGroupPoliciesResponse><ListGroupPoliciesResult><IsTruncated>false</IsTruncated><PolicyNames/></ListGroupPoliciesResult></ListGroupPoliciesResponse>`)
	case "GetPolicy":
		fmt.Fprint(w, `<GetPolicyResponse><GetPolicyResult><Policy><DefaultVersionId>v1</DefaultVersionId></Policy></GetPolicyResult></GetPolicyResponse>`)
	case "GetPolicyVersion":
		fmt.Fprint(w, `<GetPolicyVersionResponse><GetPolicyVersionResult><PolicyVersion><Document>`+doc(`{"Statement":[{"Effect":"Allow","Action":"bedrock:Invoke*","Resource":"*"}]}`)+`</Document></PolicyVersion></GetPolicyVersionResult></GetPolicyVersionResponse>`)
	default:
		http.Error(w, "unexpected "+group+" "+a, 400)
	}
}

func TestBedrockAccessKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fakeIAM))
	defer srv.Close()
	p := Provider{LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
		return aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("AK", "SK", "")}, nil
	}}
	env := integration.Env{Config: map[string]string{"regions": "us-east-1", "endpoint_url": srv.URL, "services": "iam-keys"}, Rules: &integration.Rules{}}
	targets, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Name != "ci-bot" || targets[0].Kind != "aws-iam-user" || targets[0].Findings[0].Rule != "aws/llmjacking-access-key" {
		t.Fatalf("%+v", targets)
	}
	if ids, _ := targets[0].Attributes["access_keys"].([]string); len(ids) != 1 || ids[0] != "AKIAEXAMPLECI" {
		t.Fatalf("keys: %+v", targets[0].Attributes)
	}
}

func TestSharedRoles(t *testing.T) {
	role := "arn:aws:iam::210987654321:role/agents"
	out := []integration.Target{
		{Kind: "aws-lambda", Name: "triage", Attributes: map[string]any{"role": role}},
		{Kind: "aws-ecs-service", Name: "planner", Attributes: map[string]any{"role": role}},
		{Kind: "aws-lambda", Name: "solo", Attributes: map[string]any{"role": "arn:aws:iam::210987654321:role/solo"}},
		{Kind: "aws-bedrock-agent", Name: "managed", Attributes: map[string]any{}},
	}
	sharedRoles(out)
	for i, want := range []int{1, 1, 0, 0} {
		if len(out[i].Findings) != want || (want == 1 && out[i].Findings[0].Rule != "aws/agent-shared-role") {
			t.Fatalf("%s: %+v", out[i].Name, out[i].Findings)
		}
	}
	if !strings.Contains(out[0].Findings[0].Detail, "aws-ecs-service planner") {
		t.Fatal(out[0].Findings[0].Detail)
	}
}
