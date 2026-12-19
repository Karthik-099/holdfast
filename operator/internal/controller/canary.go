package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hf "github.com/Karthik-099/holdfast/operator/api/v1alpha1"
)

const (
	CanaryFinalizer = "holdfast.dev/canary"
	CanaryLabel     = "holdfast.dev/canary" // on every Secret the operator writes; it never touches Secrets without it
	verifyEvery     = time.Hour
)

// Canary is a Holdfast canary credential. Value and Plant come only from create and generate.
type Canary struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Hint    string          `json:"hint"`
	Version int64           `json:"version"`
	Value   string          `json:"value"`
	Plant   json.RawMessage `json:"plant"`
}

func (h *Holdfast) CreateCanary(ctx context.Context, name, kind string, expiresAt *metav1.Time) (*Canary, error) {
	body := map[string]any{"name": name, "kind": kind}
	if expiresAt != nil {
		body["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	var c Canary
	return &c, h.do(ctx, http.MethodPost, "/api/v1/canaries", body, &c)
}

// GenerateCanary creates the named canary or rotates it, and returns the current value (needs an approver token).
func (h *Holdfast) GenerateCanary(ctx context.Context, kind, name string) (*Canary, error) {
	var c Canary
	q := url.Values{"kind": {kind}, "name": {name}}
	return &c, h.do(ctx, http.MethodPost, "/api/v1/canaries/generate?"+q.Encode(), struct{}{}, &c)
}

func (h *Holdfast) Canaries(ctx context.Context) ([]Canary, error) {
	var cs []Canary
	err := h.do(ctx, http.MethodGet, "/api/v1/canaries", nil, &cs) // before reading cs: return operands have no set order
	return cs, err
}

func (h *Holdfast) SetCanaryExpiry(ctx context.Context, id string, expiresAt *metav1.Time) error {
	var exp *string
	if expiresAt != nil {
		s := expiresAt.UTC().Format(time.RFC3339)
		exp = &s
	}
	return h.do(ctx, http.MethodPatch, "/api/v1/canaries/"+url.PathEscape(id), map[string]any{"expires_at": exp}, nil)
}

// DeleteCanary revokes every planted copy and deletes the canary.
func (h *Holdfast) DeleteCanary(ctx context.Context, id string) error {
	err := h.do(ctx, http.MethodDelete, "/api/v1/canaries/"+url.PathEscape(id), nil, nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == http.StatusNotFound {
		return nil
	}
	return err
}

// CanaryReconciler mints a Holdfast canary for each HoldfastCanary, writes it into the target Secret, rotates it on
// rotateEvery, and deletes it from Holdfast when the HoldfastCanary goes.
type CanaryReconciler struct {
	client.Client
	Reader   client.Reader // uncached, for Secrets (get only: no list/watch on Secrets)
	Recorder record.EventRecorder
	Now      func() time.Time
}

func (r *CanaryReconciler) Reconcile(ctx context.Context, req reconcile.Request) (ctrl.Result, error) {
	var c hf.HoldfastCanary
	if err := r.Get(ctx, req.NamespacedName, &c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !c.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, &c)
	}
	if controllerutil.AddFinalizer(&c, CanaryFinalizer) {
		if err := r.Update(ctx, &c); err != nil {
			return ctrl.Result{}, err
		}
	}
	res, err := r.reconcile(ctx, &c)
	if uerr := r.Status().Update(ctx, &c); uerr != nil {
		return ctrl.Result{}, errors.Join(err, uerr)
	}
	return res, err
}

func (r *CanaryReconciler) reconcile(ctx context.Context, c *hf.HoldfastCanary) (ctrl.Result, error) {
	st, now, name := &c.Status, r.Now(), canaryName(c)
	notReady := func(reason string, err error) (ctrl.Result, error) {
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: hf.CondReady, Status: metav1.ConditionFalse, Reason: reason, Message: err.Error(), ObservedGeneration: c.Generation})
		r.Recorder.Event(c, corev1.EventTypeWarning, reason, err.Error())
		return ctrl.Result{RequeueAfter: retryEvery}, nil
	}
	apiErr := func(err error) (ctrl.Result, error) {
		var ae *APIError
		if errors.As(err, &ae) && ae.Code >= 400 && ae.Code < 500 {
			return notReady("RequestRejected", err)
		}
		return notReady("ConnectionError", err)
	}
	every, err := parseEvery(c.Spec.RotateEvery)
	if err != nil {
		return notReady("InvalidSpec", err)
	}
	sec, err := r.targetSecret(ctx, c)
	if err != nil {
		return notReady("SecretConflict", err)
	}
	api, err := Connect(ctx, r.Reader, c.Namespace, c.Spec.ConnectionRef)
	if err != nil {
		return notReady("ConnectionError", err)
	}

	if st.CanaryID != "" { // still in Holdfast? (someone may have deleted it in the console)
		all, err := api.Canaries(ctx)
		if err != nil {
			return apiErr(err)
		}
		found := false
		for _, x := range all {
			if x.ID == st.CanaryID {
				found, st.Hint = true, x.Hint
			}
		}
		if !found {
			r.Recorder.Eventf(c, corev1.EventTypeWarning, "CanaryMissing", "canary %s is gone from Holdfast; minting a new one", st.CanaryID)
			st.CanaryID = ""
		} else if st.ObservedGeneration != c.Generation {
			if err := api.SetCanaryExpiry(ctx, st.CanaryID, c.Spec.ExpiresAt); err != nil {
				return apiErr(err)
			}
		}
	}

	var minted *Canary
	reason := ""
	switch {
	case st.CanaryID == "":
		reason = "Created"
		minted, err = api.CreateCanary(ctx, name, c.Spec.Kind, c.Spec.ExpiresAt)
		var ae *APIError
		if errors.As(err, &ae) && ae.Code == http.StatusConflict { // created before, but the status update was lost
			reason = "Adopted"
			minted, err = api.GenerateCanary(ctx, c.Spec.Kind, name)
		}
	case sec == nil || len(sec.Data[targetKey(c)]) == 0: // the value is never returned again: rotate to refill
		reason = "Refilled"
		minted, err = api.GenerateCanary(ctx, c.Spec.Kind, name)
	case every > 0 && (st.RotatedAt == nil || !now.Before(st.RotatedAt.Add(every))):
		reason = "Rotated"
		minted, err = api.GenerateCanary(ctx, c.Spec.Kind, name)
	}
	if err != nil {
		return apiErr(err)
	}
	if minted != nil {
		st.CanaryID, st.Version, st.Hint, st.RotatedAt = minted.ID, minted.Version, minted.Hint, &metav1.Time{Time: now}
		if err := r.writeSecret(ctx, c, sec, minted); err != nil {
			return notReady("SecretWriteFailed", err)
		}
		r.Recorder.Eventf(c, corev1.EventTypeNormal, reason, "canary %s version %d written to Secret %s", name, minted.Version, c.Spec.Target.SecretName)
	}
	st.ObservedGeneration = c.Generation
	meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: hf.CondReady, Status: metav1.ConditionTrue, Reason: "Planted",
		Message: "canary written to Secret " + c.Spec.Target.SecretName, ObservedGeneration: c.Generation})
	next := verifyEvery
	if every > 0 {
		next = min(next, max(st.RotatedAt.Add(every).Sub(now), time.Second))
	}
	return ctrl.Result{RequeueAfter: next}, nil
}

// finalize deletes the canary from Holdfast (which revokes its planted copies), then lets the CR go.
func (r *CanaryReconciler) finalize(ctx context.Context, c *hf.HoldfastCanary) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(c, CanaryFinalizer) {
		return ctrl.Result{}, nil
	}
	if id := c.Status.CanaryID; id != "" {
		api, err := Connect(ctx, r.Reader, c.Namespace, c.Spec.ConnectionRef)
		switch {
		case apierrors.IsNotFound(err):
			// the connection went first (e.g. namespace deletion): leave the canary live in Holdfast rather than block forever
			r.Recorder.Eventf(c, corev1.EventTypeWarning, "CanaryLeft", "cannot reach Holdfast (%v); delete canary %s there by hand", err, id)
		case err == nil:
			err = api.DeleteCanary(ctx, id)
			fallthrough
		default:
			if err != nil {
				r.Recorder.Event(c, corev1.EventTypeWarning, "DeleteFailed", err.Error())
				return ctrl.Result{RequeueAfter: retryEvery}, nil
			}
		}
	}
	controllerutil.RemoveFinalizer(c, CanaryFinalizer)
	return ctrl.Result{}, r.Update(ctx, c)
}

// targetSecret returns the target Secret, nil if it does not exist yet, or an error if it is not one of ours.
func (r *CanaryReconciler) targetSecret(ctx context.Context, c *hf.HoldfastCanary) (*corev1.Secret, error) {
	var s corev1.Secret
	err := r.Reader.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Spec.Target.SecretName}, &s)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.Labels[CanaryLabel] != "true" || !metav1.IsControlledBy(&s, c) {
		return nil, fmt.Errorf("secret %s exists and is not managed by this HoldfastCanary; refusing to overwrite it", s.Name)
	}
	return &s, nil
}

// writeSecret puts the value under the target key, plus plant's fields when plant is a flat string map (create only).
func (r *CanaryReconciler) writeSecret(ctx context.Context, c *hf.HoldfastCanary, existing *corev1.Secret, cn *Canary) error {
	key := targetKey(c)
	data := map[string][]byte{key: []byte(cn.Value)}
	var plant map[string]string
	if json.Unmarshal(cn.Plant, &plant) == nil {
		for k, v := range plant {
			if _, taken := data[k]; !taken && len(validation.IsConfigMapKey(k)) == 0 {
				data[k] = []byte(v)
			}
		}
	}
	if existing != nil {
		existing.Data = data
		return r.Update(ctx, existing)
	}
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: c.Spec.Target.SecretName, Namespace: c.Namespace, Labels: map[string]string{CanaryLabel: "true"}},
		Type: corev1.SecretTypeOpaque, Data: data}
	if err := controllerutil.SetControllerReference(c, s, r.Scheme()); err != nil {
		return err
	}
	return r.Create(ctx, s)
}

func canaryName(c *hf.HoldfastCanary) string {
	if c.Spec.Name != "" {
		return c.Spec.Name
	}
	return c.Namespace + "-" + c.Name
}

func targetKey(c *hf.HoldfastCanary) string {
	if c.Spec.Target.Key != "" {
		return c.Spec.Target.Key
	}
	return "value"
}

// parseEvery reads "30d" or "12h"; "" is no rotation.
func parseEvery(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	unit := map[byte]time.Duration{'d': 24 * time.Hour, 'h': time.Hour}[s[len(s)-1]]
	n, err := strconv.Atoi(s[:len(s)-1])
	if unit == 0 || err != nil || n <= 0 {
		return 0, fmt.Errorf("rotateEvery %q: want a positive number of days or hours, e.g. 30d or 12h", s)
	}
	return time.Duration(n) * unit, nil
}

func (r *CanaryReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&hf.HoldfastCanary{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).Complete(r)
}
