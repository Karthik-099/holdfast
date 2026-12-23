package runner

import (
	"context"
	"fmt"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// runCheck asks the cloud whether one hop of an attack path is allowed (a SubjectAccessReview or an IAM policy
// simulation; read-only, nothing runs as the checked identity) and signs the answer with the runner key as a hop
// proof: an in-toto statement verifiable with holdfast verify, like the run attestations this key signs.
func (r *Runner) runCheck(ctx context.Context, t *runnerapi.Task) (res runnerapi.TaskResult) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.TaskTimeout.D())
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			res = runnerapi.TaskResult{Error: fmt.Sprintf("provider %s panicked: %v", t.Provider, p)}
		}
	}()
	if t.Check == nil {
		return runnerapi.TaskResult{Error: "access check details missing"}
	}
	p, ok := integration.Get(t.Provider)
	c, can := p.(integration.AccessChecker)
	if !ok || !can {
		return runnerapi.TaskResult{Error: fmt.Sprintf("provider %q cannot answer access checks in this runner version", t.Provider)}
	}
	ck := t.Check
	d, err := c.CheckAccess(ctx, integration.Env{Config: t.Config, Rules: &integration.Rules{}},
		integration.AccessCheck{Identity: ck.Identity, Action: ck.Action, Resource: ck.Resource, Namespace: ck.Namespace, Name: ck.Name})
	if err != nil {
		return runnerapi.TaskResult{Error: err.Error()}
	}
	decision := "denied"
	if d.Allowed {
		decision = "allowed"
	}
	env, err := evidence.SignAccessCheck(evidence.AccessCheck{CheckID: ck.ID, ClusterID: r.creds.ClusterID, Provider: t.Provider, API: d.API,
		Identity: ck.Identity, Action: ck.Action, Resource: ck.Resource, Namespace: ck.Namespace, Name: ck.Name, Decision: decision, Reason: d.Reason,
		TechniqueID: ck.TechniqueID, Edge: ck.Edge, CheckedAt: time.Now().UTC()}, r.key)
	if err != nil {
		return runnerapi.TaskResult{Error: "sign: " + err.Error()}
	}
	return runnerapi.TaskResult{Check: env}
}
