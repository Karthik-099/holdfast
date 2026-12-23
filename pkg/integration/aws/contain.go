package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Kill-switch containment of an AWS agent: deactivate the IAM user access keys it runs with (named in the
// request), or revoke its role's active sessions (revoke.go). disable_keys needs iam:ListAccessKeys and
// iam:UpdateAccessKey on that user; keys are set Inactive, never deleted.

func (p Provider) iamConfig(ctx context.Context, env integration.Env) (aws.Config, error) {
	region := "us-east-1" // IAM is global
	if r := env.List("regions"); len(r) > 0 {
		region = r[0]
	}
	return p.awsConfig(ctx, env, region)
}

func (p Provider) iamClient(ctx context.Context, env integration.Env) (*iam.Client, error) {
	cfg, err := p.iamConfig(ctx, env)
	if err != nil {
		return nil, err
	}
	return iam.NewFromConfig(cfg), nil
}

func keyIDs(ct integration.Containment) (string, []string, error) {
	user := ct.Params["iam_user"]
	var ids []string
	for _, k := range strings.Split(ct.Params["access_key_ids"], ",") {
		if k = strings.TrimSpace(k); k != "" {
			ids = append(ids, k)
		}
	}
	if ct.Action != "disable_keys" || user == "" || len(ids) == 0 {
		return "", nil, errors.New("aws can only disable_keys, with iam_user and access_key_ids")
	}
	return user, ids, nil
}

func (p Provider) Contain(ctx context.Context, env integration.Env, ct integration.Containment) (map[string]any, error) {
	if ct.Action == "revoke_sessions" {
		return p.revokeSessions(ctx, env, ct)
	}
	if ct.DryRun {
		return nil, errors.New("only credential revocation has a dry run")
	}
	user, ids, err := keyIDs(ct)
	if err != nil {
		return nil, err
	}
	c, err := p.iamClient(ctx, env)
	if err != nil {
		return nil, err
	}
	out, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(user)})
	if err != nil {
		return nil, err
	}
	prev := map[string]any{}
	for _, k := range out.AccessKeyMetadata {
		prev[aws.ToString(k.AccessKeyId)] = string(k.Status)
	}
	for _, id := range ids {
		if _, ok := prev[id]; !ok {
			return nil, fmt.Errorf("access key %s does not belong to IAM user %s", id, user)
		}
	}
	prev2 := map[string]any{}
	for _, id := range ids {
		if _, err := c.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(user), AccessKeyId: aws.String(id), Status: types.StatusTypeInactive}); err != nil {
			// a failed containment records no previous state, so keys this call disabled could never be restored:
			// put them back and report the failure as a whole
			var rerr []error
			for done, st := range prev2 {
				if st == string(types.StatusTypeActive) {
					if _, e := c.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(user), AccessKeyId: aws.String(done), Status: types.StatusTypeActive}); e != nil {
						rerr = append(rerr, fmt.Errorf("re-activate %s: %w", done, e))
					}
				}
			}
			return nil, errors.Join(append([]error{fmt.Errorf("disable %s: %w", id, err)}, rerr...)...)
		}
		prev2[id] = prev[id]
	}
	return map[string]any{"iam_user": user, "keys": prev2}, nil
}

func (p Provider) Restore(ctx context.Context, env integration.Env, ct integration.Containment) error {
	if ct.Action == "revoke_sessions" {
		return p.restoreSessions(ctx, env, ct)
	}
	user, ids, err := keyIDs(ct)
	if err != nil {
		return err
	}
	if u, _ := ct.Previous["iam_user"].(string); u != user {
		return fmt.Errorf("previous state is for IAM user %q, not %q", u, user)
	}
	keys, ok := ct.Previous["keys"].(map[string]any)
	if !ok {
		return errors.New("previous key states are missing")
	}
	c, err := p.iamClient(ctx, env)
	if err != nil {
		return err
	}
	for id, st := range keys {
		if st != string(types.StatusTypeActive) || !slices.Contains(ids, id) {
			continue // a key that was already inactive stays inactive; a key the containment did not name is not touched
		}
		if _, err := c.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: aws.String(user), AccessKeyId: aws.String(id), Status: types.StatusTypeActive}); err != nil {
			return err
		}
	}
	return nil
}
