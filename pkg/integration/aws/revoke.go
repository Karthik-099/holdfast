package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// revoke_sessions: AWS's documented way to revoke a role's active sessions. An inline policy named
// holdfast-revoke-sessions denies every action to sessions of the role issued before now (aws:TokenIssueTime), so
// temporary credentials the agent already holds stop working even though they have not expired. Sessions issued
// afterwards are not affected. Restore deletes the policy (or puts back the one of that name that was there), which
// makes still-unexpired old sessions valid again.
//
// Needs iam:GetRolePolicy, iam:PutRolePolicy and iam:DeleteRolePolicy on the role. The dry run also needs iam:GetRole
// (on the role and on the runner's own role) and iam:SimulatePrincipalPolicy on the runner's own principal.

const revokePolicy = "holdfast-revoke-sessions"

var roleNameRe = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)

// revokeDoc denies everything to sessions issued before t.
func revokeDoc(t time.Time) string {
	b, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{
		"Sid": "HoldfastRevokeOlderSessions", "Effect": "Deny", "Action": "*", "Resource": "*",
		"Condition": map[string]any{"DateLessThan": map[string]string{"aws:TokenIssueTime": t.UTC().Format(time.RFC3339)}},
	}}})
	return string(b)
}

// currentPolicy returns the role's inline policy named holdfast-revoke-sessions, if there is one.
func currentPolicy(ctx context.Context, c *iam.Client, role string) (doc string, exists bool, err error) {
	out, err := c.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(revokePolicy)})
	var nse *types.NoSuchEntityException
	if errors.As(err, &nse) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	doc, err = url.QueryUnescape(aws.ToString(out.PolicyDocument)) // IAM returns policy documents URL-encoded
	return doc, true, err
}

func sessionRole(ct integration.Containment) (string, error) {
	role := ct.Params["role"]
	if !roleNameRe.MatchString(role) || len(ct.Params) != 1 {
		return "", errors.New("revoke_sessions takes one param, role: an IAM role name")
	}
	return role, nil
}

func (p Provider) revokeSessions(ctx context.Context, env integration.Env, ct integration.Containment) (map[string]any, error) {
	role, err := sessionRole(ct)
	if err != nil {
		return nil, err
	}
	cfg, err := p.iamConfig(ctx, env)
	if err != nil {
		return nil, err
	}
	c := iam.NewFromConfig(cfg)
	prevDoc, existed, err := currentPolicy(ctx, c, role)
	if err != nil {
		return nil, err
	}
	if ct.DryRun {
		return revokeDryRun(ctx, c, sts.NewFromConfig(cfg), role, existed)
	}
	// rounded up: a session issued in this very second is older than the halt too
	before := time.Now().UTC().Add(time.Second).Truncate(time.Second)
	if _, err := c.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(revokePolicy),
		PolicyDocument: aws.String(revokeDoc(before))}); err != nil {
		return nil, err
	}
	prev := map[string]any{"role": role, "policy": revokePolicy, "existed": existed, "revoked_before": before.Format(time.RFC3339)}
	if existed {
		prev["previous_document"] = prevDoc
	}
	return prev, nil
}

func (p Provider) restoreSessions(ctx context.Context, env integration.Env, ct integration.Containment) error {
	role, err := sessionRole(ct)
	if err != nil {
		return err
	}
	if r, _ := ct.Previous["role"].(string); r != role {
		return fmt.Errorf("previous state is for role %q, not %q", r, role)
	}
	existed, ok := ct.Previous["existed"].(bool)
	if !ok {
		return errors.New("previous state is missing")
	}
	c, err := p.iamClient(ctx, env)
	if err != nil {
		return err
	}
	if existed {
		doc, err := restorable(ct.Previous["previous_document"])
		if err != nil {
			return err
		}
		_, err = c.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(revokePolicy), PolicyDocument: aws.String(doc)})
		return err
	}
	_, err = c.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(revokePolicy)})
	var nse *types.NoSuchEntityException
	if errors.As(err, &nse) {
		return nil // already gone
	}
	return err
}

// restorable checks a previous policy document before restore puts it back. Previous state reaches the runner from
// the control plane, so it is not trusted as text: only a document of Deny statements is re-attached (one that
// grants anything is refused), and a Holdfast revoke document is rebuilt from its timestamp.
func restorable(v any) (string, error) {
	doc, _ := v.(string)
	var d struct {
		Statement json.RawMessage
	}
	if doc == "" || json.Unmarshal([]byte(doc), &d) != nil {
		return "", errors.New("previous policy document is missing or not JSON")
	}
	var sts []map[string]any
	if json.Unmarshal(d.Statement, &sts) != nil {
		var one map[string]any
		if json.Unmarshal(d.Statement, &one) != nil || one == nil {
			return "", errors.New("previous policy document has no statements")
		}
		sts = []map[string]any{one}
	}
	for _, st := range sts {
		if st["Effect"] != "Deny" {
			return "", fmt.Errorf("previous %s policy has a statement that is not a Deny: not putting it back", revokePolicy)
		}
	}
	if len(sts) == 1 && sts[0]["Sid"] == "HoldfastRevokeOlderSessions" {
		cond, _ := sts[0]["Condition"].(map[string]any)
		lt, _ := cond["DateLessThan"].(map[string]any)
		ts, _ := lt["aws:TokenIssueTime"].(string)
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			return "", errors.New("previous revoke policy has no valid aws:TokenIssueTime")
		}
		return revokeDoc(t), nil
	}
	return doc, nil
}

// revokeDryRun changes nothing: it asks IAM's policy simulator whether the runner's own principal may write the
// role's inline policies. The simulator evaluates identity policies and permissions boundaries; a resource-side
// or organisation-level deny it does not model can still make the real revocation fail.
func revokeDryRun(ctx context.Context, c *iam.Client, s *sts.Client, role string, existed bool) (map[string]any, error) {
	me, err := s.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, err
	}
	principal := aws.ToString(me.Arn)
	// arn:aws:sts::<account>:assumed-role/<role>/<session> is not a simulator source: use the role's own ARN
	if _, rest, ok := strings.Cut(principal, ":assumed-role/"); ok {
		name, _, _ := strings.Cut(rest, "/")
		r, err := c.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
		if err != nil {
			return nil, fmt.Errorf("look up the runner's own role %s: %w", name, err)
		}
		principal = aws.ToString(r.Role.Arn)
	}
	target, err := c.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(role)})
	if err != nil {
		return nil, err
	}
	actions := []string{"iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy"}
	out, err := c.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{PolicySourceArn: aws.String(principal), ActionNames: actions,
		ResourceArns: []string{aws.ToString(target.Role.Arn)}})
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, r := range out.EvaluationResults {
		allowed[aws.ToString(r.EvalActionName)] = r.EvalDecision == types.PolicyEvaluationDecisionTypeAllowed
	}
	var denied []string
	for _, a := range actions {
		if !allowed[a] {
			denied = append(denied, a)
		}
	}
	if len(denied) > 0 {
		return nil, fmt.Errorf("dry run: %s may not %s on role %s", principal, strings.Join(denied, ", "), role)
	}
	return map[string]any{"dry_run": true, "role": role, "role_arn": aws.ToString(target.Role.Arn), "principal": principal, "policy_exists": existed,
		"would": "attach inline policy " + revokePolicy + " denying every session of the role issued before the halt"}, nil
}
