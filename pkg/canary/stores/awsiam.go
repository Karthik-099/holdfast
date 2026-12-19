package stores

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
)

// aws_iam is a "fires on use" canary: a real IAM user that may do nothing (an explicit deny-all inline policy)
// with a real access key. Any use of the key is logged by CloudTrail; an EventBridge rule matching the key id
// forwards the event to an API destination that posts it to the control plane's beacon URL, so the sighting
// arrives even if the attacker never touches anything Holdfast watches. The store mints the credential itself:
// the control plane then watches the returned access key id.
//
// Limits: EventBridge rules are regional, so calls are caught in AWS_REGION plus global services (IAM, STS
// GetCallerIdentity) when AWS_REGION is us-east-1; the rule receives read-only events because it is created in
// ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS state. CloudTrail delivery takes a few minutes.

const denyPolicyName = "deny-all" // also the marker that the user is a canary Holdfast may delete

var iamUser = regexp.MustCompile(`^[\w+=,.@-]{1,48}$`) // 48, not 64: resource names derive from it

func init() {
	register("aws_iam", "IAM user name; a deny-all user + access key whose every use fires through CloudTrail → EventBridge (AWS_REGION, workload identity with IAM and EventBridge rights)",
		func(path string) error {
			if !iamUser.MatchString(path) {
				return errors.New("path must be an IAM user name (letters, digits and +=,.@_-, at most 48)")
			}
			return nil
		},
		func(env Env) (Store, error) { return &awsIAM{env: env}, nil })
}

type awsIAM struct {
	env Env
	c   *iam.Client
}

func (a *awsIAM) client(ctx context.Context) (*iam.Client, error) {
	if a.c != nil {
		return a.c, nil
	}
	cfg, err := awsCreds(ctx, a.env)
	if err != nil {
		return nil, err
	}
	a.c = iam.NewFromConfig(cfg)
	return a.c, nil
}

func notFound(err error) bool {
	var nse *types.NoSuchEntityException
	var ae smithy.APIError
	return errors.As(err, &nse) || errors.Is(err, ErrNotFound) || (errors.As(err, &ae) && ae.ErrorCode() == "NoSuchEntity")
}

func (a *awsIAM) names(user string) (rule, conn, dest, role string) {
	n := "audit-forwarder-" + user // neutral: an insider listing rules or roles should not spot a decoy
	return n, n, n, n
}

const denyAll = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`

func (a *awsIAM) Plant(ctx context.Context, user string, s Secret) (Result, error) {
	c, err := a.client(ctx)
	if err != nil {
		return Result{}, err
	}
	if _, err := c.CreateUser(ctx, &iam.CreateUserInput{UserName: &user}); err != nil {
		var ee *types.EntityAlreadyExistsException
		if !errors.As(err, &ee) {
			return Result{}, fmt.Errorf("create user: %w", err)
		}
		if err := a.owned(ctx, user); err != nil {
			return Result{}, err
		}
	}
	if _, err := c.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: &user, PolicyName: aws.String(denyPolicyName), PolicyDocument: aws.String(denyAll)}); err != nil {
		return Result{}, fmt.Errorf("deny-all policy: %w", err)
	}
	return a.newKey(ctx, user, s.Beacon)
}

// owned refuses to touch an existing user that is not a Holdfast canary.
func (a *awsIAM) owned(ctx context.Context, user string) error {
	_, err := a.c.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: &user, PolicyName: aws.String(denyPolicyName)})
	if notFound(err) {
		return fmt.Errorf("IAM user %s exists and is not a Holdfast canary (no %s policy); refusing to touch it", user, denyPolicyName)
	}
	return err
}

// newKey creates a fresh access key, deletes the user's older keys and points the EventBridge rule at the new
// key and the previous one (the control plane still alerts on the previous version for a grace window).
func (a *awsIAM) newKey(ctx context.Context, user, beacon string) (Result, error) {
	c := a.c
	keys, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
	if err != nil {
		return Result{}, fmt.Errorf("list keys: %w", err)
	}
	old := keys.AccessKeyMetadata
	slices.SortFunc(old, func(x, y types.AccessKeyMetadata) int {
		return aws.ToTime(x.CreateDate).Compare(aws.ToTime(y.CreateDate))
	})
	if len(old) >= 2 { // IAM allows two keys per user
		if _, err := c.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: &user, AccessKeyId: old[0].AccessKeyId}); err != nil {
			return Result{}, fmt.Errorf("delete key: %w", err)
		}
		old = old[1:]
	}
	k, err := c.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: &user})
	if err != nil {
		return Result{}, fmt.Errorf("create key: %w", err)
	}
	id, secret := aws.ToString(k.AccessKey.AccessKeyId), aws.ToString(k.AccessKey.SecretAccessKey)
	watch := []string{id}
	for _, o := range old {
		watch = append(watch, aws.ToString(o.AccessKeyId))
		if _, err := c.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: &user, AccessKeyId: o.AccessKeyId}); err != nil && !notFound(err) {
			return Result{}, fmt.Errorf("delete old key: %w", err)
		}
	}
	if beacon != "" {
		if err := a.wire(ctx, user, beacon, watch); err != nil {
			return Result{}, err
		}
	}
	return Result{Version: id, Value: id, Fields: map[string]string{"aws_access_key_id": id, "aws_secret_access_key": secret}}, nil
}

// wire creates (or updates) connection → API destination → rule → target, and the role EventBridge assumes.
func (a *awsIAM) wire(ctx context.Context, user, beacon string, keys []string) error {
	ruleName, connName, destName, roleName := a.names(user)
	var conn struct{ ConnectionArn string }
	err := awsJSON(ctx, a.env, "events", "AWSEvents.DescribeConnection", map[string]any{"Name": connName}, &conn)
	if errors.Is(err, ErrNotFound) {
		// the beacon token is in the URL; EventBridge insists on some authorization, so send a harmless header
		err = awsJSON(ctx, a.env, "events", "AWSEvents.CreateConnection", map[string]any{"Name": connName, "AuthorizationType": "API_KEY",
			"AuthParameters": map[string]any{"ApiKeyAuthParameters": map[string]string{"ApiKeyName": "X-Holdfast-Source", "ApiKeyValue": "eventbridge"}}}, &conn) //nolint:gosec // G101: a fixed, non-secret header
	}
	if err != nil {
		return fmt.Errorf("eventbridge connection: %w", err)
	}
	var dest struct{ ApiDestinationArn string }
	destIn := map[string]any{"Name": destName, "ConnectionArn": conn.ConnectionArn, "InvocationEndpoint": beacon,
		"HttpMethod": "POST", "InvocationRateLimitPerSecond": 1}
	if err := awsJSON(ctx, a.env, "events", "AWSEvents.UpdateApiDestination", destIn, &dest); errors.Is(err, ErrNotFound) {
		err = awsJSON(ctx, a.env, "events", "AWSEvents.CreateApiDestination", destIn, &dest)
		if err != nil {
			return fmt.Errorf("api destination: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("api destination: %w", err)
	}
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	role, err := a.c.CreateRole(ctx, &iam.CreateRoleInput{RoleName: &roleName, AssumeRolePolicyDocument: &trust})
	var roleArn string
	if err == nil {
		roleArn = aws.ToString(role.Role.Arn)
	} else {
		var ee *types.EntityAlreadyExistsException
		if !errors.As(err, &ee) {
			return fmt.Errorf("eventbridge role: %w", err)
		}
		got, err := a.c.GetRole(ctx, &iam.GetRoleInput{RoleName: &roleName})
		if err != nil {
			return fmt.Errorf("eventbridge role: %w", err)
		}
		roleArn = aws.ToString(got.Role.Arn)
	}
	invoke, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow",
		"Action": "events:InvokeApiDestination", "Resource": dest.ApiDestinationArn}}})
	if _, err := a.c.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: &roleName, PolicyName: aws.String("invoke-beacon"), PolicyDocument: aws.String(string(invoke))}); err != nil {
		return fmt.Errorf("eventbridge role policy: %w", err)
	}
	pattern, _ := json.Marshal(map[string]any{"detail-type": []string{"AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"},
		"detail": map[string]any{"userIdentity": map[string]any{"accessKeyId": keys}}})
	if err := awsJSON(ctx, a.env, "events", "AWSEvents.PutRule", map[string]any{"Name": ruleName, "EventPattern": string(pattern),
		"State": "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"}, nil); err != nil {
		return fmt.Errorf("eventbridge rule: %w", err)
	}
	if err := awsJSON(ctx, a.env, "events", "AWSEvents.PutTargets", map[string]any{"Rule": ruleName,
		"Targets": []map[string]any{{"Id": "holdfast-beacon", "Arn": dest.ApiDestinationArn, "RoleArn": roleArn}}}, nil); err != nil {
		return fmt.Errorf("eventbridge target: %w", err)
	}
	return nil
}

func (a *awsIAM) Rotate(ctx context.Context, user string, s Secret) (Result, error) {
	if _, err := a.client(ctx); err != nil {
		return Result{}, err
	}
	if err := a.owned(ctx, user); err != nil {
		return Result{}, err
	}
	return a.newKey(ctx, user, s.Beacon)
}

func (a *awsIAM) Revoke(ctx context.Context, user string) error {
	c, err := a.client(ctx)
	if err != nil {
		return err
	}
	if _, err := c.GetUser(ctx, &iam.GetUserInput{UserName: &user}); notFound(err) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if err := a.owned(ctx, user); err != nil {
		return err
	}
	ruleName, connName, destName, roleName := a.names(user)
	ignore := func(err error) error {
		if err == nil || notFound(err) {
			return nil
		}
		return err
	}
	steps := []func() error{
		func() error {
			return awsJSON(ctx, a.env, "events", "AWSEvents.RemoveTargets", map[string]any{"Rule": ruleName, "Ids": []string{"holdfast-beacon"}}, nil)
		},
		func() error {
			return awsJSON(ctx, a.env, "events", "AWSEvents.DeleteRule", map[string]any{"Name": ruleName}, nil)
		},
		func() error {
			return awsJSON(ctx, a.env, "events", "AWSEvents.DeleteApiDestination", map[string]any{"Name": destName}, nil)
		},
		func() error {
			return awsJSON(ctx, a.env, "events", "AWSEvents.DeleteConnection", map[string]any{"Name": connName}, nil)
		},
		func() error {
			_, err := c.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: &roleName, PolicyName: aws.String("invoke-beacon")})
			return err
		},
		func() error { _, err := c.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: &roleName}); return err },
		func() error {
			keys, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
			if err != nil {
				return err
			}
			for _, k := range keys.AccessKeyMetadata {
				if _, err := c.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{UserName: &user, AccessKeyId: k.AccessKeyId}); !notFound(err) && err != nil {
					return err
				}
			}
			return nil
		},
		func() error {
			_, err := c.DeleteUserPolicy(ctx, &iam.DeleteUserPolicyInput{UserName: &user, PolicyName: aws.String(denyPolicyName)})
			return err
		},
		func() error { _, err := c.DeleteUser(ctx, &iam.DeleteUserInput{UserName: &user}); return err },
	}
	for _, step := range steps {
		if err := ignore(step()); err != nil {
			return fmt.Errorf("revoke %s: %w", user, err)
		}
	}
	return nil
}

func (a *awsIAM) Verify(ctx context.Context, user, value string) error {
	c, err := a.client(ctx)
	if err != nil {
		return err
	}
	keys, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: &user})
	if notFound(err) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	for _, k := range keys.AccessKeyMetadata {
		if aws.ToString(k.AccessKeyId) == value && k.Status == types.StatusTypeActive {
			return nil
		}
	}
	return ErrMismatch
}
