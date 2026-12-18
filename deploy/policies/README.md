# Deployment gate policies

Holdfast's deployment gate answers one question: may this agent ship? An agent is refused while it has open
findings at or above `gate.block_severity`, or, with `gate.require_tested`, before it has ever been tested. Unknown
workloads are always allowed. There are three ways to enforce it at admission. Pick one per cluster.

| | Built-in webhook (runner chart `gate.enabled`) | Kyverno (`kyverno/`) | OPA Gatekeeper (`gatekeeper/`) |
|---|---|---|---|
| Extra software | none | Kyverno 1.13+ | Gatekeeper 3.11+ and `holdfast-operator` as the external data provider |
| Credential | a per-cluster gate URL token (`POST /api/v1/clusters/{id}/gate-token`), in the webhook config | a Viewer API token in a Secret Kyverno reads | the operator's HoldfastConnection token |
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
- **Gatekeeper needs TLS.** The provider must be HTTPS with a CA Gatekeeper trusts: give the operator chart a
  `kubernetes.io/tls` Secret for `<release>-provider.<namespace>.svc` (cert-manager is fine) and its CA as
  `gatekeeperProvider.caBundle`. The provider does not authenticate Gatekeeper's client certificate; restrict who
  can reach it with a NetworkPolicy if gate decisions are sensitive in your cluster.

## Kyverno

1. `kubectl -n kyverno create secret generic holdfast-gate --from-literal=token=<Viewer API token>`
2. Edit the control plane URL (and `caBundle` for a private CA) in `kyverno/holdfast-gate.yaml`.
3. `kubectl apply -f kyverno/holdfast-gate.yaml`, then `kubectl label ns <agents-ns> holdfast.dev/gate=enabled`.

Start with `failureAction: Audit` to see what would be refused.

## Gatekeeper

1. Install `deploy/helm/holdfast-operator` with `gatekeeperProvider.enabled=true`, `connection=<ns>/<HoldfastConnection>`,
   `tlsSecret` and `caBundle`. The chart creates the `holdfast-gate` Provider (or apply `gatekeeper/provider.yaml`).
2. `kubectl apply -f gatekeeper/template.yaml` (ConstraintTemplate and Constraint).
3. Label the namespaces to check.

## Tetragon

The kernel hooks the runner uses for twin pods (file opens, TCP connects) are in
`deploy/helm/holdfast-runner/files/tracingpolicy.yaml`; the runner chart installs them with `tetragon.enabled=true`.
