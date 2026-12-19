# Canary credentials

A canary is a fake credential (cloud key, API key, DB password, service account) planted in a real secret store.
Nobody legitimate ever uses it, so any use is an incident: Holdfast raises it to every enabled notifier.

The control plane never holds your secret-store credentials. Planting, rotating and revoking run in a **runner**
inside your cluster, with the runner's own identity. Holdfast sends the runner "put this value at this path"; the
runner reports back `planted` or `failed`.

## Pathways

| Pathway | Use when | How |
|---|---|---|
| Placement via runner | Plant into Vault, cloud secret managers, Kubernetes, GitHub, 1Password, Doppler, a DB row, a document | Console, CLI, Terraform or `POST /api/v1/canaries/{id}/placements` |
| External Secrets Operator | You already sync secrets with ESO | [`external-secrets.yaml`](external-secrets.yaml): Webhook generator + ExternalSecret |
| Operator CRD | Write a canary into a Kubernetes Secret per namespace | `HoldfastCanary` (chart `holdfast-operator`) |
| Terraform | Canaries as code | `holdfast_canary` + `holdfast_canary_placement` |
| Cloud identity that alerts on use | An AWS key, GCP service account or Azure app whose *use* fires a beacon | [`aws/`](aws/fires-on-use.md), [`gcp/`](gcp/main.tf), [`azure/`](azure/main.tf) |

### CLI

```sh
holdfast canary create --kind aws_key --store vault:kv/prod/payments --rotate 30d
```

### Operator

```yaml
apiVersion: holdfast.dev/v1alpha1
kind: HoldfastCanary
metadata: { name: payments-api, namespace: payments }
spec:
  connectionRef: holdfast          # a HoldfastConnection in this namespace
  kind: api_key
  target: { secretName: payments-legacy-api, key: value }
  rotateEvery: 30d                 # optional
```

The operator creates the canary, writes the value into the Secret (owned by the CR, labelled
`holdfast.dev/canary=true`), and deletes the canary in Holdfast when the CR is deleted. It never overwrites a Secret it
did not create. It needs an **Approver**-role token (creating canaries and `/api/v1/canaries/generate`, used for
`rotateEvery` and to refill a deleted Secret).

The label and the ownerReference to a `HoldfastCanary` mark the Secret as a decoy to anyone who can read Secret
metadata in that namespace. Where that matters, plant with a runner placement (`kubernetes` store) instead: it writes a
plain Secret with no Holdfast label or annotation.

### Terraform

```hcl
resource "holdfast_canary" "payments" {
  name         = "payments-aws-key"
  kind         = "aws_key"
  rotate_every = "30d"
}

resource "holdfast_canary_placement" "vault" {
  canary_id = holdfast_canary.payments.id
  store     = "vault"
  path      = "kv/prod/payments"
}
```

`value` and `plant` are returned once, at creation, and kept in Terraform state: protect the state.

## Runner configuration per store

Set these on the runner Deployment (Helm chart `holdfast-runner`). Prefer workload identity over static keys.
Stores without their variables are simply unavailable on that runner.

| Store | Path format | Runner needs |
|---|---|---|
| `vault` | `kv/prod/payments` | `VAULT_ADDR` and one of `VAULT_TOKEN`, `VAULT_ROLE_ID` + `VAULT_SECRET_ID` (AppRole), `VAULT_K8S_ROLE` (Kubernetes auth). Policy: create/update/delete on the paths you plant to |
| `aws_secretsmanager`, `aws_ssm` | secret name / parameter name | `AWS_REGION` + workload identity (IRSA or EKS Pod Identity) |
| `aws_iam` | IAM user name | as above, plus the permissions in [`aws/fires-on-use.md`](aws/fires-on-use.md) |
| `azure_keyvault` | `vault-name/secret-name` | azidentity: AKS workload identity, or `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` (+ `AZURE_CLIENT_SECRET` / federated token) |
| `gcp_secretmanager` | `projects/P/secrets/S` | Application Default Credentials (GKE Workload Identity) |
| `kubernetes` | `namespace/secret-name` | the runner's in-cluster ServiceAccount needs `secrets` create, get, delete in the target namespaces |
| `github_actions` | `owner/repo/SECRET_NAME` | `GITHUB_TOKEN` (fine-grained: Secrets read/write on those repos) |
| `onepassword` | `vault/item` | `OP_CONNECT_HOST`, `OP_CONNECT_TOKEN` (1Password Connect) |
| `doppler` | `project/config/SECRET` | `DOPPLER_TOKEN` |
| `postgres_row` | `schema.table` | `HOLDFAST_CANARY_PG_DSN` (a role that can insert/delete in that table only) |
| `document` | file name | `HOLDFAST_CANARY_DOC_DIR` (a mounted volume the runner writes to) |
| `beacon` | free text, for the responder | nothing: the credential lives elsewhere and reports use to `/api/v1/beacons/{token}` |

Store credentials stay in the runner: they are never sent to, stored in, or readable from the control plane.
Deleting a placement queues a revoke in the store; deleting a canary revokes every planted copy first.
