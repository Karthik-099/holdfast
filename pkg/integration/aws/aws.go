// Package aws discovers AI agents in AWS accounts: Bedrock Agents, Lambda functions and ECS services.
// Credentials come from the runner's environment (IRSA on EKS, ECS task role, EC2 instance profile),
// optionally assuming a read-only role per account. No AWS keys are stored by Holdfast.
package aws

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Provider is registered with the default AWS credential chain. Tests inject LoadConfig.
type Provider struct {
	LoadConfig func(ctx context.Context, region string) (aws.Config, error)
}

func init() { integration.Register(Provider{}) }

var services = []string{"bedrock", "lambda", "ecs"}

// optional services are valid but not in the default set (they need extra IAM read permissions).
var optional = []string{"iam-keys"}

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "aws", Name: "Amazon Web Services", Category: "Cloud",
		Description: "Finds Bedrock Agents (and whether a Guardrail is attached), Lambda functions and ECS services that hold LLM credentials or run agent/MCP images.",
		Discovers:   []string{"aws-bedrock-agent", "aws-lambda", "aws-ecs-service", "aws-iam-user"},
		Permissions: "Read-only IAM: sts:GetCallerIdentity, bedrock:ListAgents, lambda:ListFunctions, ecs:ListClusters, ecs:ListServices, ecs:DescribeServices, ecs:DescribeTaskDefinition; for blast radius also iam:ListAttachedRolePolicies, iam:ListRolePolicies, iam:GetRolePolicy, iam:GetPolicy, iam:GetPolicyVersion; for iam-keys also iam:ListUsers, iam:ListAccessKeys, iam:ListAttachedUserPolicies, iam:ListUserPolicies, iam:GetUserPolicy, iam:ListGroupsForUser, iam:ListAttachedGroupPolicies, iam:ListGroupPolicies, iam:GetGroupPolicy. Attach to the runner's role (IRSA / task role / instance profile) or to role_arn.",
		Fields: []integration.Field{
			{Key: "regions", Label: "Regions", Type: integration.Text, Required: true, Placeholder: "us-east-1, eu-west-1"},
			{Key: "role_arn", Label: "Role to assume", Type: integration.Text, Placeholder: "arn:aws:iam::123456789012:role/holdfast-readonly", Help: "Optional. For cross-account discovery; otherwise the runner's own identity is used."},
			{Key: "external_id", Label: "External ID", Type: integration.Secret, Help: "Optional external ID required by the role's trust policy."},
			{Key: "services", Label: "Services", Type: integration.Text, Default: strings.Join(services, ", "), Help: "Comma-separated subset of: " + strings.Join(slices.Concat(services, optional), ", ") + ". iam-keys finds IAM users whose long-lived access keys can invoke Bedrock models."},
			{Key: "endpoint_url", Label: "Endpoint override", Type: integration.Text, Help: "Advanced: custom endpoint (VPC endpoint proxy or LocalStack)."},
		},
	}
}

func (p Provider) awsConfig(ctx context.Context, env integration.Env, region string) (aws.Config, error) {
	var cfg aws.Config
	var err error
	if p.LoadConfig != nil {
		cfg, err = p.LoadConfig(ctx, region)
	} else {
		cfg, err = config.LoadDefaultConfig(ctx, config.WithRegion(region))
	}
	if err != nil {
		return cfg, err
	}
	if ep := env.Get("endpoint_url", ""); ep != "" {
		cfg.BaseEndpoint = aws.String(ep)
	}
	if role := env.Get("role_arn", ""); role != "" {
		ext := env.Get("external_id", "")
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), role, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "holdfast-discovery"
			if ext != "" {
				o.ExternalID = aws.String(ext)
			}
		}))
	}
	return cfg, nil
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	regions := env.List("regions")
	if len(regions) == 0 {
		return integration.TestResult{Message: "at least one region is required"}, nil
	}
	cfg, err := p.awsConfig(ctx, env, regions[0])
	if err != nil {
		return integration.TestResult{Message: "load AWS credentials: " + err.Error()}, nil
	}
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return integration.TestResult{Message: "AWS rejected the credentials: " + err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: fmt.Sprintf("Authenticated to account %s as %s", aws.ToString(id.Account), aws.ToString(id.Arn)),
		Details: map[string]any{"account": aws.ToString(id.Account), "arn": aws.ToString(id.Arn)}}, nil
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	want := env.List("services")
	if len(want) == 0 {
		want = services
	}
	for _, s := range want {
		if !slices.Contains(services, s) && !slices.Contains(optional, s) {
			return nil, fmt.Errorf("unknown service %q (valid: %s)", s, strings.Join(slices.Concat(services, optional), ", "))
		}
	}
	var out []integration.Target
	for _, region := range env.List("regions") {
		cfg, err := p.awsConfig(ctx, env, region)
		if err != nil {
			return nil, err
		}
		if slices.Contains(want, "bedrock") {
			t, err := bedrockAgents(ctx, bedrockagent.NewFromConfig(cfg), region)
			if err != nil {
				return nil, fmt.Errorf("bedrock %s: %w", region, err)
			}
			out = append(out, t...)
		}
		if slices.Contains(want, "lambda") {
			t, err := lambdas(ctx, lambda.NewFromConfig(cfg), region, env.Rules)
			if err != nil {
				return nil, fmt.Errorf("lambda %s: %w", region, err)
			}
			out = append(out, t...)
		}
		if slices.Contains(want, "ecs") {
			t, err := ecsServices(ctx, ecs.NewFromConfig(cfg), region, env.Rules)
			if err != nil {
				return nil, fmt.Errorf("ecs %s: %w", region, err)
			}
			out = append(out, t...)
		}
	}
	sharedRoles(out)
	if regions := env.List("regions"); len(regions) > 0 && (len(out) > 0 || slices.Contains(want, "iam-keys")) {
		cfg, err := p.awsConfig(ctx, env, regions[0]) // IAM is global
		if err != nil {
			return nil, err
		}
		ic := iam.NewFromConfig(cfg)
		rolePermissions(ctx, ic, out)
		if slices.Contains(want, "iam-keys") {
			t, err := bedrockKeys(ctx, ic, time.Now())
			if err != nil {
				return nil, fmt.Errorf("iam-keys: %w", err)
			}
			out = append(out, t...)
		}
	}
	return out, nil
}

// rolePermissions records each workload role's IAM grants for blast-radius reports. Missing IAM read access is
// noted on the target, not fatal: discovery still works without it.
func rolePermissions(ctx context.Context, c *iam.Client, targets []integration.Target) {
	type res struct {
		grants []blast.Grant
		err    error
	}
	cache := map[string]res{}
	for i := range targets {
		arn, _ := targets[i].Attributes["role"].(string)
		if arn == "" {
			continue
		}
		r, ok := cache[arn]
		if !ok {
			r.grants, r.err = roleGrants(ctx, c, arn)
			cache[arn] = r
		}
		if r.err != nil {
			targets[i].Attributes["permissions_error"] = "cannot read IAM policies: " + r.err.Error()
			continue
		}
		targets[i].Attributes["permissions"] = r.grants
	}
}

func roleGrants(ctx context.Context, c *iam.Client, arn string) ([]blast.Grant, error) {
	name := arn[strings.LastIndex(arn, "/")+1:]
	var out []blast.Grant
	add := func(via, doc string) error {
		d, err := url.QueryUnescape(doc) // IAM returns policy documents URL-encoded
		if err != nil {
			return err
		}
		g, err := blast.IAMGrants(arn, via, d)
		out = append(out, g...)
		return err
	}
	attached := iam.NewListAttachedRolePoliciesPaginator(c, &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(name)})
	for attached.HasMorePages() {
		pg, err := attached.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, ap := range pg.AttachedPolicies {
			doc, err := policyDoc(ctx, c, ap.PolicyArn)
			if err != nil {
				return nil, err
			}
			if err := add(aws.ToString(ap.PolicyName), doc); err != nil {
				return nil, err
			}
		}
	}
	inline := iam.NewListRolePoliciesPaginator(c, &iam.ListRolePoliciesInput{RoleName: aws.String(name)})
	for inline.HasMorePages() {
		pg, err := inline.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, pn := range pg.PolicyNames {
			rp, err := c.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(pn)})
			if err != nil {
				return nil, err
			}
			if err := add(pn+" (inline)", aws.ToString(rp.PolicyDocument)); err != nil {
				return nil, err
			}
		}
	}
	blast.Sort(out)
	return out, nil
}

func bedrockAgents(ctx context.Context, c *bedrockagent.Client, region string) ([]integration.Target, error) {
	pg := bedrockagent.NewListAgentsPaginator(c, &bedrockagent.ListAgentsInput{})
	var out []integration.Target
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, a := range page.AgentSummaries {
			t := integration.Target{
				Kind: "aws-bedrock-agent", Name: aws.ToString(a.AgentName), Ref: region + "/bedrock-agent/" + aws.ToString(a.AgentId),
				Signals: []string{"managed-agent:bedrock"},
				Attributes: map[string]any{"region": region, "agent_id": aws.ToString(a.AgentId), "status": string(a.AgentStatus),
					"latest_version": aws.ToString(a.LatestAgentVersion), "description": aws.ToString(a.Description)},
			}
			if a.GuardrailConfiguration == nil || aws.ToString(a.GuardrailConfiguration.GuardrailIdentifier) == "" {
				t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "aws/bedrock-no-guardrail",
					Title: "No Bedrock Guardrail attached", Detail: "Prompt-attack and sensitive-information filters are not applied to this agent."})
			} else {
				t.Attributes["guardrail"] = aws.ToString(a.GuardrailConfiguration.GuardrailIdentifier)
			}
			out = append(out, t)
		}
	}
	return out, nil
}

func lambdas(ctx context.Context, c *lambda.Client, region string, r *integration.Rules) ([]integration.Target, error) {
	pg := lambda.NewListFunctionsPaginator(c, &lambda.ListFunctionsInput{})
	var out []integration.Target
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for i := range page.Functions {
			f := &page.Functions[i]
			name := aws.ToString(f.FunctionName)
			var vars map[string]string
			if f.Environment != nil {
				vars = f.Environment.Variables // Lambda env values are literal (not secret references)
			}
			signals, findings := r.EnvSignals("lambda "+name, vars)
			var layers []string
			for _, l := range f.Layers {
				layers = append(layers, aws.ToString(l.Arn))
				if r.IsAgentImage(aws.ToString(l.Arn)) {
					signals = append(signals, "layer:"+aws.ToString(l.Arn))
				}
			}
			if r.IsAgentImage(name) {
				signals = append(signals, "name:"+name)
			}
			if len(signals) == 0 {
				continue
			}
			out = append(out, integration.Target{
				Kind: "aws-lambda", Name: name, Ref: aws.ToString(f.FunctionArn), Signals: signals, Findings: findings,
				Attributes: map[string]any{"region": region, "runtime": string(f.Runtime), "role": aws.ToString(f.Role), "layers": layers},
			})
		}
	}
	return out, nil
}

func ecsServices(ctx context.Context, c *ecs.Client, region string, r *integration.Rules) ([]integration.Target, error) {
	var out []integration.Target
	clusters := ecs.NewListClustersPaginator(c, &ecs.ListClustersInput{})
	for clusters.HasMorePages() {
		cp, err := clusters.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, cluster := range cp.ClusterArns {
			svcs := ecs.NewListServicesPaginator(c, &ecs.ListServicesInput{Cluster: aws.String(cluster)})
			for svcs.HasMorePages() {
				sp, err := svcs.NextPage(ctx)
				if err != nil {
					return nil, err
				}
				for chunk := range slices.Chunk(sp.ServiceArns, 10) { // DescribeServices takes at most 10
					ds, err := c.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: aws.String(cluster), Services: chunk})
					if err != nil {
						return nil, err
					}
					for j := range ds.Services {
						svc := &ds.Services[j]
						td, err := c.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{TaskDefinition: svc.TaskDefinition})
						if err != nil {
							return nil, err
						}
						name := aws.ToString(svc.ServiceName)
						var signals, images []string
						var findings []integration.Finding
						for k := range td.TaskDefinition.ContainerDefinitions {
							cd := &td.TaskDefinition.ContainerDefinitions[k]
							img := aws.ToString(cd.Image)
							images = append(images, img)
							if r.IsAgentImage(img) || r.IsAgentImage(aws.ToString(cd.Name)) {
								signals = append(signals, "image:"+img)
							}
							vals := map[string]string{}
							for _, kv := range cd.Environment {
								vals[aws.ToString(kv.Name)] = aws.ToString(kv.Value)
							}
							for _, s := range cd.Secrets {
								vals[aws.ToString(s.Name)] = "" // from Secrets Manager / SSM: a reference, not a literal
							}
							s, f := r.EnvSignals("ecs "+name+"/"+aws.ToString(cd.Name), vals)
							signals, findings = append(signals, s...), append(findings, f...)
							if aws.ToBool(cd.Privileged) {
								findings = append(findings, integration.Finding{Severity: integration.SevCritical, Rule: "aws/ecs-privileged", Title: "Privileged container " + aws.ToString(cd.Name)})
							}
						}
						if len(signals) == 0 {
							continue
						}
						out = append(out, integration.Target{
							Kind: "aws-ecs-service", Name: name, Ref: aws.ToString(svc.ServiceArn), Signals: signals, Findings: findings,
							Attributes: map[string]any{"region": region, "cluster": cluster, "task_definition": aws.ToString(svc.TaskDefinition), "images": images, "launch_type": string(svc.LaunchType),
								"role": aws.ToString(td.TaskDefinition.TaskRoleArn)},
						})
					}
				}
			}
		}
	}
	return out, nil
}
