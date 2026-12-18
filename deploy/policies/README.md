# Deployment gate policies

Holdfast's deployment gate answers one question: may this agent ship? An agent is refused while it has open
findings at or above `gate.block_severity`, or, with `gate.require_tested`, before it has ever been tested. Unknown
workloads are always allowed. There are three ways to enforce it at admission. Pick one per cluster.

| | Built-in webhook (runner chart `gate.enabled`) | Kyverno (`kyverno/`) | OPA Gatekeeper (`gatekeeper/`) |
|---|---|---|---|
| Extra software | none | Kyverno 1.13 to 1.19 (1.20 removed `kyverno.io/v1` ClusterPolicy execution; a `ValidatingPolicy` version is not written yet) | Gatekeeper 3.11+ and `holdfast-operator` as the external data provider |
| Credential | a per-cluster gate URL token (`POST /api/v1/clusters/{id}/gate-token`), in the webhook config | an API token in a Secret Kyverno reads (tokens carry their user's role; Viewers cannot create tokens, so use a dedicated Operator user) | the operator's HoldfastConnection token |
| Agent match | registered agents of *this cluster* | registered agents of the whole org, by name | same as Kyverno |
| Fail mode | `gate.failurePolicy` (Ignore by default) | fails closed: an unreachable Holdfast blocks matching deploys | fails closed (set `enforcementAction: warn` to fail open) |
| Reporting | Holdfast audit log | Kyverno PolicyReports, `Audit` mode | Gatekeeper audit, `dryrun`/`warn` |
| Best for | clusters with no policy engine | clusters already standardised on Kyverno | clusters already standardised on Gatekeeper |

All three check only namespaces labelled `holdfast.dev/gate=enabled`, and match a workload to an agent by its
`holdfast.dev/agent` label, then by name.

Trade-offs worth knowing:

- **One engine, one place.** If you already run Kyverno or Gatekeeper, exceptions, audit reports and break-glass
  live where the platform team already looks. The built-in webhook is simpler but is one more webhook to own.
- **Credentials.** Kyverno and Gatekeeper call the org-wide `GET /api/v1/gate` with an API token; anyone who can read
  the Secret (or, for Kyverno, the policy if you inline it) can read gate decisions for every agent. The built-in
  webhook's token only works for its own cluster's admission endpoint.
- **Cluster scoping.** The built-in webhook only matches agents registered to its own cluster; the policy engines
  match by name across the org, so two clusters with an agent of the same name share a decision.
- **Latency and outages.** Every matching create/update makes a call to Holdfast (Kyverno directly, Gatekeeper via
  the operator). Kyverno and Gatekeeper fail closed as written; keep the namespace label narrow, and know how to
  label a namespace out (`holdfast.dev/gate-`) in an incident.
- **Gatekeeper uses mutual TLS.** The provider must be HTTPS with a CA Gatekeeper trusts: give the operator chart a
  `kubernetes.io/tls` Secret for `<release>-provider.<namespace>.svc` (cert-manager is fine) and its CA as
  `gatekeeperProvider.caBundle`. In the other direction the provider requires a client certificate signed by
  Gatekeeper's CA, so nothing else in the cluster can read gate decisions (see below).

## Kyverno

1. Create a dedicated Operator user, sign in as it and create an API token (`POST /api/v1/tokens`), then
   `kubectl -n kyverno create secret generic holdfast-gate --from-literal=token=<that token>`
2. Edit the control plane URL (and `caBundle` for a private CA) in `kyverno/holdfast-gate.yaml`.
3. `kubectl apply -f kyverno/holdfast-gate.yaml`, then `kubectl label ns <agents-ns> holdfast.dev/gate=enabled`.

Start with `failureAction: Audit` to see what would be refused.

**NetworkPolicy:** Kyverno and the operator call the control plane from inside the cluster. If they reach it by its
Service rather than through your ingress, add their namespaces (for example `kyverno` and the operator's) to
`networkPolicy.ingressNamespaces` in the `holdfast` chart, or the calls time out and, because the policies fail
closed, matching deploys are refused.

**Built-in webhook URL:** the Kubernetes API server only calls admission webhooks over HTTPS, so `gate.url` must be an
`https://` address with a certificate the API server trusts (normally your ingress); an in-cluster `http://` URL
cannot work.

## Gatekeeper

1. Install `deploy/helm/holdfast-operator` with `gatekeeperProvider.enabled=true`, `connection=<ns>/<HoldfastConnection>`,
   `tlsSecret` and `caBundle`. The chart creates the `holdfast-gate` Provider (or apply `gatekeeper/provider.yaml`).
2. `kubectl apply -f gatekeeper/template.yaml` (ConstraintTemplate and Constraint).
3. Label the namespaces to check.

### Client certificate (mTLS)

Gatekeeper 3.11+ always calls providers over HTTPS and attaches its own certificate: the `tls.crt` of the
`gatekeeper-webhook-server-cert` Secret, issued by Gatekeeper's cert-controller for
`gatekeeper-webhook-service.<gatekeeper namespace>.svc` and, with external data on, carrying the clientAuth usage.
The provider verifies it against that Secret's `ca.crt` (`tls.RequireAndVerifyClientCert`) and, by default, checks
the name (`gatekeeperProvider.clientName`; set it to match a non-default namespace or `--cert-service-name`, or
empty to accept any certificate the CA signed). A pod cannot mount a Secret from another namespace, so put the CA in
the operator's namespace:

```sh
kubectl -n gatekeeper-system get secret gatekeeper-webhook-server-cert -o jsonpath='{.data.ca\.crt}' | base64 -d > gatekeeper-ca.crt
kubectl -n holdfast-system create secret generic gatekeeper-ca --from-file=ca.crt=gatekeeper-ca.crt
helm upgrade --install holdfast-operator deploy/helm/holdfast-operator -n holdfast-system \
  --set gatekeeperProvider.enabled=true --set gatekeeperProvider.clientCA.secretName=gatekeeper-ca ...
```

Gatekeeper regenerates its CA if the Secret is deleted or the CA nears expiry; a copied CA then goes stale and
Gatekeeper's calls are refused (fail closed). To track it automatically, sync `ca.crt` with trust-manager (a Bundle
whose target is a ConfigMap: `clientCA.configMapName`) or a Secret replicator. The operator re-reads its certificate,
key and the CA when the mounted files change, without a restart. If you run Gatekeeper with `--disable-cert-rotation`
and your own certificates, point `clientCA` at the CA that issued Gatekeeper's certificate.

## Tetragon

The kernel hooks the runner uses for twin pods (file opens, TCP connects) are in
`deploy/helm/holdfast-runner/files/tracingpolicy.yaml`; the runner chart installs them with `tetragon.enabled=true`.
