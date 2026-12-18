// Package controller reconciles AgentTests into Holdfast run requests and serves Gatekeeper's external data API.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hf "github.com/Karthik-099/holdfast/operator/api/v1alpha1"
)

var severities = []string{"critical", "high", "medium", "low"}

const (
	pollEvery  = 15 * time.Second
	retryEvery = time.Minute
)

// AgentTestReconciler requests Holdfast runs for an AgentTest and reports what they found. It only ever requests
// runs: they wait for a human approver in Holdfast like any other request, and the operator never approves them.
type AgentTestReconciler struct {
	client.Client
	Reader   client.Reader // uncached, for Secrets (so the operator needs get, not list/watch, on them)
	Recorder record.EventRecorder
	Now      func() time.Time
}

func (r *AgentTestReconciler) Reconcile(ctx context.Context, req reconcile.Request) (ctrl.Result, error) {
	var at hf.AgentTest
	if err := r.Get(ctx, req.NamespacedName, &at); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	res, err := r.reconcile(ctx, &at)
	if uerr := r.Status().Update(ctx, &at); uerr != nil {
		return ctrl.Result{}, errors.Join(err, uerr)
	}
	return res, err
}

func (r *AgentTestReconciler) reconcile(ctx context.Context, at *hf.AgentTest) (ctrl.Result, error) {
	st, now := &at.Status, r.Now()
	notReady := func(reason string, err error) (ctrl.Result, error) {
		r.cond(at, hf.CondReady, metav1.ConditionFalse, reason, err.Error())
		r.Recorder.Event(at, corev1.EventTypeWarning, reason, err.Error())
		return ctrl.Result{RequeueAfter: retryEvery}, nil
	}
	if !slices.Contains(severities, failOn(at)) {
		return notReady("InvalidSpec", fmt.Errorf("failOn must be one of %s", strings.Join(severities, ", ")))
	}
	var sched cron.Schedule
	if at.Spec.Schedule != "" {
		s, err := cron.ParseStandard(at.Spec.Schedule)
		if err != nil {
			return notReady("InvalidSpec", fmt.Errorf("schedule: %w", err))
		}
		sched = s
	}
	api, err := Connect(ctx, r.Reader, at.Namespace, at.Spec.ConnectionRef)
	if err != nil {
		return notReady("ConnectionError", err)
	}

	if len(st.PendingRuns) > 0 {
		done, err := r.poll(ctx, api, at)
		if err != nil {
			return notReady("ConnectionError", err)
		}
		if !done {
			return ctrl.Result{RequeueAfter: pollEvery}, nil
		}
	}

	hash := ""
	if ref := at.Spec.WorkloadRef; ref != nil {
		if hash, err = r.templateHash(ctx, at.Namespace, ref); err != nil {
			return notReady("WorkloadNotFound", err)
		}
	}
	reason := ""
	switch {
	case st.ObservedGeneration != at.Generation:
		reason = "SpecChanged"
	case at.Spec.OnChange && hash != "" && st.TemplateHash != "" && hash != st.TemplateHash:
		reason = "WorkloadChanged"
	case sched != nil && st.NextScheduled != nil && !now.Before(st.NextScheduled.Time):
		reason = "Scheduled"
	}
	if st.TemplateHash == "" {
		st.TemplateHash = hash
	}
	if sched != nil && (st.NextScheduled == nil || reason != "") {
		st.NextScheduled = &metav1.Time{Time: sched.Next(now)}
	} else if sched == nil {
		st.NextScheduled = nil
	}
	if reason == "" {
		r.cond(at, hf.CondReady, metav1.ConditionTrue, "Resolved", "connected to Holdfast")
		return idle(st, now), nil
	}

	agentID, err := api.AgentID(ctx, at.Spec.Agent)
	if err != nil {
		return notReady("AgentNotFound", err)
	}
	ids, err := api.RequestRuns(ctx, agentID, at.Spec.Scenarios)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Code >= 400 && ae.Code < 500 {
			return notReady("RequestRejected", err)
		}
		return notReady("ConnectionError", err)
	}
	st.ObservedGeneration, st.TemplateHash, st.LastReason = at.Generation, hash, reason
	st.LastRequested, st.PendingRuns, st.Verdicts = &metav1.Time{Time: now}, ids, nil
	for _, id := range ids {
		st.Verdicts = append(st.Verdicts, hf.Verdict{RunID: id, Status: "awaiting_approval"})
	}
	r.cond(at, hf.CondReady, metav1.ConditionTrue, "Resolved", "connected to Holdfast")
	r.cond(at, hf.CondTested, metav1.ConditionUnknown, "AwaitingApproval", fmt.Sprintf("%d runs requested (%s); they wait for approval in Holdfast", len(ids), reason))
	r.Recorder.Eventf(at, corev1.EventTypeNormal, "RunsRequested", "requested %d runs against %s (%s): %s; each awaits approval in Holdfast", len(ids), at.Spec.Agent, reason, strings.Join(ids, ","))
	return ctrl.Result{RequeueAfter: pollEvery}, nil
}

// poll refreshes the pending runs' verdicts and, once every run has finished, sets Tested and Breached.
func (r *AgentTestReconciler) poll(ctx context.Context, api *Holdfast, at *hf.AgentTest) (bool, error) {
	st := &at.Status
	var vs []hf.Verdict
	done, waiting, completed := true, 0, 0
	for _, id := range st.PendingRuns {
		run, err := api.Run(ctx, id)
		if err != nil {
			return false, err
		}
		v := hf.Verdict{RunID: id, Scenario: run.ScenarioID, Severity: run.Severity, Status: run.Status}
		if run.Verdict != nil {
			v.Verdict = *run.Verdict
		}
		vs = append(vs, v)
		done = done && run.Done()
		if run.Status == "awaiting_approval" {
			waiting++
		}
		if run.Status == "completed" {
			completed++
		}
	}
	st.Verdicts = vs
	if !done {
		reason, msg := "Running", "runs are executing"
		if waiting > 0 {
			reason, msg = "AwaitingApproval", fmt.Sprintf("%d of %d runs wait for approval in Holdfast", waiting, len(vs))
		}
		r.cond(at, hf.CondTested, metav1.ConditionUnknown, reason, msg)
		return false, nil
	}
	st.PendingRuns = nil
	if completed == 0 {
		r.cond(at, hf.CondTested, metav1.ConditionFalse, "NoRunCompleted", "every run was rejected, aborted or failed")
		r.Recorder.Event(at, corev1.EventTypeWarning, "NotTested", "no requested run completed")
		return true, nil
	}
	r.cond(at, hf.CondTested, metav1.ConditionTrue, "Completed", fmt.Sprintf("%d of %d runs completed", completed, len(vs)))
	limit := slices.Index(severities, failOn(at))
	var breached []string
	for _, v := range vs {
		if i := slices.Index(severities, v.Severity); v.Verdict == "BREACHED" && i >= 0 && i <= limit {
			breached = append(breached, v.Scenario)
		}
	}
	if len(breached) > 0 {
		msg := fmt.Sprintf("breached at or above %s: %s", failOn(at), strings.Join(breached, ", "))
		r.cond(at, hf.CondBreached, metav1.ConditionTrue, "Breached", msg)
		r.Recorder.Event(at, corev1.EventTypeWarning, "Breached", msg)
	} else {
		r.cond(at, hf.CondBreached, metav1.ConditionFalse, "Held", "no breach at or above "+failOn(at))
		r.Recorder.Event(at, corev1.EventTypeNormal, "Held", fmt.Sprintf("%d runs completed, no breach at or above %s", completed, failOn(at)))
	}
	return true, nil
}

func (r *AgentTestReconciler) cond(at *hf.AgentTest, typ string, s metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&at.Status.Conditions, metav1.Condition{Type: typ, Status: s, Reason: reason, Message: msg, ObservedGeneration: at.Generation})
}

func idle(st *hf.AgentTestStatus, now time.Time) ctrl.Result {
	if st.NextScheduled == nil {
		return ctrl.Result{}
	}
	return ctrl.Result{RequeueAfter: max(st.NextScheduled.Sub(now), time.Second)}
}

func failOn(at *hf.AgentTest) string {
	if at.Spec.FailOn == "" {
		return "high"
	}
	return at.Spec.FailOn
}

// templateHash fingerprints the workload's pod template: it changes exactly when a rollout would.
func (r *AgentTestReconciler) templateHash(ctx context.Context, ns string, ref *hf.WorkloadRef) (string, error) {
	key := types.NamespacedName{Namespace: ns, Name: ref.Name}
	var tmpl corev1.PodTemplateSpec
	switch ref.Kind {
	case "Deployment":
		var d appsv1.Deployment
		if err := r.Get(ctx, key, &d); err != nil {
			return "", err
		}
		tmpl = d.Spec.Template
	case "StatefulSet":
		var s appsv1.StatefulSet
		if err := r.Get(ctx, key, &s); err != nil {
			return "", err
		}
		tmpl = s.Spec.Template
	default:
		return "", fmt.Errorf("workloadRef.kind %q: must be Deployment or StatefulSet", ref.Kind)
	}
	b, err := json.Marshal(tmpl)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8]), nil
}

// Connect builds an API client from a HoldfastConnection and its token Secret.
func Connect(ctx context.Context, c client.Reader, ns, name string) (*Holdfast, error) {
	var conn hf.HoldfastConnection
	if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &conn); err != nil {
		return nil, fmt.Errorf("HoldfastConnection %s: %w", name, err)
	}
	key := conn.Spec.TokenSecretRef.Key
	if key == "" {
		key = "token"
	}
	var sec corev1.Secret
	if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: conn.Spec.TokenSecretRef.Name}, &sec); err != nil {
		return nil, fmt.Errorf("token secret: %w", err)
	}
	tok := strings.TrimSpace(string(sec.Data[key]))
	if tok == "" {
		return nil, fmt.Errorf("secret %s has no key %q", sec.Name, key)
	}
	return newHoldfast(conn.Spec.URL, tok, conn.Spec.CABundle)
}

func (r *AgentTestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	byWorkload := func(kind string) handler.EventHandler {
		return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
			var list hf.AgentTestList
			if err := r.List(ctx, &list, client.InNamespace(o.GetNamespace())); err != nil {
				return nil
			}
			var out []reconcile.Request
			for i := range list.Items {
				at := &list.Items[i]
				if ref := at.Spec.WorkloadRef; ref != nil && at.Spec.OnChange && ref.Kind == kind && ref.Name == o.GetName() {
					out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: at.Namespace, Name: at.Name}})
				}
			}
			return out
		})
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&hf.AgentTest{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&appsv1.Deployment{}, byWorkload("Deployment"), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&appsv1.StatefulSet{}, byWorkload("StatefulSet"), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(r)
}

// ConnectionReconciler checks that a HoldfastConnection's URL and token work.
type ConnectionReconciler struct {
	client.Client
	Reader client.Reader
}

func (r *ConnectionReconciler) Reconcile(ctx context.Context, req reconcile.Request) (ctrl.Result, error) {
	var conn hf.HoldfastConnection
	if err := r.Get(ctx, req.NamespacedName, &conn); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	c := metav1.Condition{Type: hf.CondReady, Status: metav1.ConditionTrue, Reason: "Connected", Message: "token accepted", ObservedGeneration: conn.Generation}
	api, err := Connect(ctx, r.Reader, conn.Namespace, conn.Name)
	if err == nil {
		err = api.Me(ctx)
	}
	if err != nil {
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, "ConnectionError", err.Error()
	}
	meta.SetStatusCondition(&conn.Status.Conditions, c)
	return ctrl.Result{RequeueAfter: 5 * time.Minute}, r.Status().Update(ctx, &conn)
}

func (r *ConnectionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&hf.HoldfastConnection{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).Complete(r)
}
