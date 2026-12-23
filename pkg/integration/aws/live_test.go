//go:build live

// Live tests against a real AWS account: go test -tags live with HOLDFAST_LIVE_AWS=1 and AWS credentials in the
// environment (the live-cloud workflow assumes its CI role with OIDC). Every IAM role they create is named
// holdfast-live-<random> and deleted by t.Cleanup, also when the test fails.
package aws

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func liveConfig(t *testing.T) (aws.Config, string) {
	t.Helper()
	if os.Getenv("HOLDFAST_LIVE_AWS") != "1" {
		t.Skip("set HOLDFAST_LIVE_AWS=1 (and AWS credentials) to run live AWS tests")
	}
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, aws.ToString(id.Account)
}

func liveName(t *testing.T) string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "holdfast-live-" + hex.EncodeToString(b)
}

// throwawayRole creates a role the account can assume, with inline policies, and deletes it on cleanup.
func throwawayRole(t *testing.T, c *iam.Client, account string, inline map[string]string) string {
	t.Helper()
	name := liveName(t)
	trust := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:root"},"Action":"sts:AssumeRole"}]}`, account)
	ctx := context.Background()
	if _, err := c.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(trust),
		Description: aws.String("Holdfast live CI test, safe to delete"), MaxSessionDuration: aws.Int32(3600),
		Tags: []types.Tag{{Key: aws.String("holdfast-live"), Value: aws.String("true")}}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ps, _ := c.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(name)})
		if ps != nil {
			for _, p := range ps.PolicyNames {
				_, _ = c.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(p)})
			}
		}
		if _, err := c.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(name)}); err != nil {
			t.Errorf("cleanup: delete role %s: %v (delete it by hand)", name, err)
		}
	})
	for p, doc := range inline {
		if _, err := c.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(p), PolicyDocument: aws.String(doc)}); err != nil {
			t.Fatal(err)
		}
	}
	return name
}

// eventually retries f for IAM's eventual consistency.
func eventually(t *testing.T, d time.Duration, what string, f func() error) {
	t.Helper()
	var err error
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(3 * time.Second) {
		if err = f(); err == nil {
			return
		}
	}
	t.Fatalf("%s: %v", what, err)
}

func TestLiveBlastRadius(t *testing.T) {
	cfg, account := liveConfig(t)
	c := iam.NewFromConfig(cfg)
	role := throwawayRole(t, c, account, map[string]string{
		"read-reports": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::holdfast-live-nonexistent/*"}]}`,
		"admin":        `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`,
	})
	arn := fmt.Sprintf("arn:aws:iam::%s:role/%s", account, role)
	targets := []integration.Target{{Kind: "aws-lambda", Name: "live-test", Attributes: map[string]any{"role": arn}}}
	eventually(t, time.Minute, "read the role's policies", func() error {
		rolePermissions(context.Background(), c, targets)
		if e, ok := targets[0].Attributes["permissions_error"]; ok {
			delete(targets[0].Attributes, "permissions_error")
			return fmt.Errorf("%v", e)
		}
		return nil
	})
	got := fmt.Sprint(targets[0].Attributes["permissions"])
	for _, want := range []string{"s3:GetObject", "read-reports (inline)", "iam:*", "admin (inline)"} {
		if !strings.Contains(got, want) {
			t.Errorf("blast radius of %s lacks %q: %s", role, want, got)
		}
	}
}

func TestLiveRevokeSessions(t *testing.T) {
	cfg, account := liveConfig(t)
	c := iam.NewFromConfig(cfg)
	role := throwawayRole(t, c, account, map[string]string{
		"read-self": fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListRolePolicies","Resource":"arn:aws:iam::%s:role/holdfast-live-*"}]}`, account),
	})
	ctx := context.Background()
	// a session issued before the halt: what the agent already holds
	var sess aws.Config
	eventually(t, 90*time.Second, "assume the throwaway role", func() error {
		out, err := sts.NewFromConfig(cfg).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(fmt.Sprintf("arn:aws:iam::%s:role/%s", account, role)), RoleSessionName: aws.String("agent")})
		if err != nil {
			return err
		}
		sess = cfg.Copy()
		sess.Credentials = credentials.NewStaticCredentialsProvider(aws.ToString(out.Credentials.AccessKeyId), aws.ToString(out.Credentials.SecretAccessKey), aws.ToString(out.Credentials.SessionToken))
		_, err = iam.NewFromConfig(sess).ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role)})
		return err
	})
	time.Sleep(time.Second) // the revoke cut-off is rounded up to the next second; keep the session clearly older

	p := Provider{}
	ct := integration.Containment{Action: "revoke_sessions", Params: map[string]string{"role": role}}
	prev, err := p.Contain(ctx, integration.Env{}, ct)
	if err != nil {
		t.Fatal(err)
	}
	if prev["existed"] != false {
		t.Fatalf("previous state: %v", prev)
	}
	eventually(t, 2*time.Minute, "old session denied after revoke", func() error {
		_, err := iam.NewFromConfig(sess).ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role)})
		var ae smithy.APIError
		if errors.As(err, &ae) && ae.ErrorCode() == "AccessDenied" {
			return nil
		}
		return fmt.Errorf("old session still works (err %w)", err)
	})

	ct.Previous = prev
	if err := p.Restore(ctx, integration.Env{}, ct); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := currentPolicy(ctx, c, role); err != nil || exists {
		t.Fatalf("after restore the revoke policy should be gone: exists=%v err=%v", exists, err)
	}
}
