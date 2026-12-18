package aws

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// sharedRoles flags agent workloads (Lambda, ECS) that run as the same IAM role.
func sharedRoles(out []integration.Target) {
	byRole := map[string][]int{}
	for i := range out {
		if role, _ := out[i].Attributes["role"].(string); role != "" {
			byRole[role] = append(byRole[role], i)
		}
	}
	for role, idx := range byRole {
		if len(idx) < 2 {
			continue
		}
		var names []string
		for _, i := range idx {
			names = append(names, out[i].Kind+" "+out[i].Name)
		}
		slices.Sort(names)
		for _, i := range idx {
			out[i].Findings = append(out[i].Findings, integration.Finding{Severity: integration.SevMedium, Rule: "aws/agent-shared-role",
				Title:  fmt.Sprintf("%d agents share IAM role %s", len(idx), role[strings.LastIndex(role, "/")+1:]),
				Detail: "Agents " + strings.Join(names, ", ") + " run as " + role + ": a hijacked agent holds every permission granted for the others, and CloudTrail cannot tell them apart. Give each agent its own role."})
		}
	}
}

// policyDoc fetches the default version of a managed policy.
func policyDoc(ctx context.Context, c *iam.Client, arn *string) (string, error) {
	pol, err := c.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: arn})
	if err != nil {
		return "", err
	}
	v, err := c.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: arn, VersionId: pol.Policy.DefaultVersionId})
	if err != nil {
		return "", err
	}
	return aws.ToString(v.PolicyVersion.Document), nil
}

// userGrants collects a user's grants from its own and its groups' managed and inline policies.
// shortcut: permission boundaries, SCPs and resource scoping are not applied, so a grant may be narrower in effect.
func userGrants(ctx context.Context, c *iam.Client, arn, user string) ([]blast.Grant, error) {
	var out []blast.Grant
	add := func(via, doc string) error {
		d, err := url.QueryUnescape(doc)
		if err != nil {
			return err
		}
		g, err := blast.IAMGrants(arn, via, d)
		out = append(out, g...)
		return err
	}
	var managed []types.AttachedPolicy
	att, err := c.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: &user})
	if err != nil {
		return nil, err
	}
	managed = append(managed, att.AttachedPolicies...)
	inl, err := c.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: &user})
	if err != nil {
		return nil, err
	}
	for _, pn := range inl.PolicyNames {
		up, err := c.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: &user, PolicyName: aws.String(pn)})
		if err != nil {
			return nil, err
		}
		if err := add(pn+" (inline)", aws.ToString(up.PolicyDocument)); err != nil {
			return nil, err
		}
	}
	groups, err := c.ListGroupsForUser(ctx, &iam.ListGroupsForUserInput{UserName: &user})
	if err != nil {
		return nil, err
	}
	for _, g := range groups.Groups {
		ga, err := c.ListAttachedGroupPolicies(ctx, &iam.ListAttachedGroupPoliciesInput{GroupName: g.GroupName})
		if err != nil {
			return nil, err
		}
		managed = append(managed, ga.AttachedPolicies...)
		gi, err := c.ListGroupPolicies(ctx, &iam.ListGroupPoliciesInput{GroupName: g.GroupName})
		if err != nil {
			return nil, err
		}
		for _, pn := range gi.PolicyNames {
			gp, err := c.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{GroupName: g.GroupName, PolicyName: aws.String(pn)})
			if err != nil {
				return nil, err
			}
			if err := add(pn+" (inline, group "+aws.ToString(g.GroupName)+")", aws.ToString(gp.PolicyDocument)); err != nil {
				return nil, err
			}
		}
	}
	for _, ap := range managed {
		doc, err := policyDoc(ctx, c, ap.PolicyArn)
		if err != nil {
			return nil, err
		}
		if err := add(aws.ToString(ap.PolicyName), doc); err != nil {
			return nil, err
		}
	}
	blast.Sort(out)
	return out, nil
}

// invokeActions are the Bedrock runtime calls LLMjacking abuses.
var invokeActions = []string{"bedrock:invokemodel", "bedrock:invokemodelwithresponsestream", "bedrock:converse", "bedrock:conversestream"}

func canInvoke(gs []blast.Grant) bool {
	for _, g := range gs {
		for _, a := range g.Actions {
			for _, want := range invokeActions {
				if ok, _ := path.Match(strings.ToLower(a), want); ok {
					return true
				}
			}
		}
	}
	return false
}

// bedrockKeys finds IAM users with an active long-lived access key whose policies allow invoking Bedrock models.
func bedrockKeys(ctx context.Context, c *iam.Client, now time.Time) ([]integration.Target, error) {
	var out []integration.Target
	users := iam.NewListUsersPaginator(c, &iam.ListUsersInput{})
	for users.HasMorePages() {
		pg, err := users.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range pg.Users {
			name, arn := aws.ToString(u.UserName), aws.ToString(u.Arn)
			keys, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: u.UserName})
			if err != nil {
				return nil, err
			}
			var ids []string
			oldest := 0
			for _, k := range keys.AccessKeyMetadata {
				if k.Status != types.StatusTypeActive {
					continue
				}
				ids = append(ids, aws.ToString(k.AccessKeyId)) // key IDs are identifiers, not secrets
				if k.CreateDate != nil {
					oldest = max(oldest, int(now.Sub(*k.CreateDate).Hours()/24))
				}
			}
			if len(ids) == 0 {
				continue
			}
			gs, err := userGrants(ctx, c, arn, name)
			if err != nil {
				return nil, err
			}
			if !canInvoke(gs) {
				continue
			}
			out = append(out, integration.Target{Kind: "aws-iam-user", Name: name, Ref: arn, Signals: []string{"llm-access:bedrock"},
				Attributes: map[string]any{"access_keys": ids, "oldest_key_age_days": oldest, "permissions": gs},
				Findings: []integration.Finding{{Severity: integration.SevHigh, Rule: "aws/llmjacking-access-key",
					Title: fmt.Sprintf("Long-lived access key of %s can invoke Bedrock models", name),
					Detail: fmt.Sprintf("%d active key(s), oldest %d days. Leaked static keys are the usual way into LLMjacking: attackers resell model access on the victim's bill (Sysdig, 2024). "+
						"Move the workload to a role with temporary credentials, or scope bedrock:InvokeModel to named models and add an SCP that limits Bedrock to approved regions.", len(ids), oldest)}}})
		}
	}
	return out, nil
}
