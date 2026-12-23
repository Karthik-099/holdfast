package aws

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

var (
	roleARNRe   = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)
	iamActionRe = regexp.MustCompile(`^[a-z0-9-]{2,32}:[A-Za-z0-9*]{1,128}$`)
	resARNRe    = regexp.MustCompile(`^(\*|arn:aws(-[a-z]+)*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[^\s]+)$`)
)

// CheckAccess asks IAM's policy simulator whether a role may perform an action on a resource. It needs
// iam:SimulatePrincipalPolicy on the role; nothing is called as the role. The simulator applies the role's
// identity policies, permission boundary and Organizations SCPs; resource policies are not passed to it.
func (p Provider) CheckAccess(ctx context.Context, env integration.Env, ck integration.AccessCheck) (integration.AccessDecision, error) {
	if !roleARNRe.MatchString(ck.Identity) || !iamActionRe.MatchString(ck.Action) || !resARNRe.MatchString(ck.Resource) || len(ck.Resource) > 2048 {
		return integration.AccessDecision{}, fmt.Errorf("not an IAM role access check: %q %q %q", ck.Identity, ck.Action, ck.Resource)
	}
	c, err := p.iamClient(ctx, env)
	if err != nil {
		return integration.AccessDecision{}, err
	}
	out, err := c.SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{PolicySourceArn: &ck.Identity, ActionNames: []string{ck.Action}, ResourceArns: []string{ck.Resource}})
	if err != nil {
		return integration.AccessDecision{}, err
	}
	d := integration.AccessDecision{API: "iam:SimulatePrincipalPolicy", Reason: "no simulation result"}
	if len(out.EvaluationResults) > 0 {
		r := out.EvaluationResults[0]
		d.Allowed = r.EvalDecision == types.PolicyEvaluationDecisionTypeAllowed
		d.Reason = strings.ReplaceAll(string(r.EvalDecision), "Deny", " deny")
		for _, m := range r.MatchedStatements {
			if m.SourcePolicyId != nil {
				d.Reason += " (" + *m.SourcePolicyId + ")"
				break
			}
		}
	}
	return d, nil
}
