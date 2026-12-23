package integration

import "context"

// Containment is a kill-switch action on a discovered production agent.
type Containment struct {
	Action   string            // scale_to_zero | deny_all_netpol | disable_keys | revoke_sessions | rotate_sa_token
	Target   Target            // as discovered
	Params   map[string]string // disable_keys: iam_user, access_key_ids (comma-separated); revoke_sessions: role
	Previous map[string]any    // restore: what Contain returned
	// DryRun (revoke_sessions, rotate_sa_token only): change nothing, check the runner has the permissions and
	// return what would be revoked.
	DryRun bool
}

// Container is implemented by providers that can contain an agent they discovered. Contain returns what it
// changed, so Restore can put it back.
type Container interface {
	Contain(ctx context.Context, env Env, c Containment) (previous map[string]any, err error)
	Restore(ctx context.Context, env Env, c Containment) error
}

// AccessCheck asks the cloud, read-only, whether Identity may perform Action on Resource: a Kubernetes
// SubjectAccessReview ("<verb> <resource>[/<subresource>]" in Namespace, optionally on the object Name) or an AWS
// IAM policy simulation (an IAM action on a resource ARN or "*"). Nothing is executed as the identity.
type AccessCheck struct {
	Identity  string // system:serviceaccount:<ns>:<name> | IAM role ARN
	Action    string
	Resource  string
	Namespace string
	Name      string
}

// AccessDecision is the cloud's answer to an AccessCheck. API names the call that gave it.
type AccessDecision struct {
	Allowed bool
	Reason  string
	API     string
}

// AccessChecker is implemented by providers that can answer access checks.
type AccessChecker interface {
	CheckAccess(ctx context.Context, env Env, c AccessCheck) (AccessDecision, error)
}
