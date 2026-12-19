# The runner in the cluster plants it with its own Vault credentials; Terraform never sees them.
resource "holdfast_canary_placement" "vault" {
  canary_id = holdfast_canary.payments.id
  store     = "vault"
  path      = "kv/prod/payments"
}

resource "holdfast_canary_placement" "k8s" {
  canary_id = holdfast_canary.payments.id
  store     = "kubernetes"
  path      = "payments/aws-credentials"
}
