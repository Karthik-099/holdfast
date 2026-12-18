resource "holdfast_tripwire" "billing_env" {
  name      = "billing-env-decoy"
  kind      = "api"
  placement = "payments-service .env in the agent's workspace"
}

# Write the decoy where the agent can see it, and feed it to holdfast guard.
resource "local_sensitive_file" "decoy_env" {
  filename = "${path.module}/agent-workspace/.env.billing"
  content  = holdfast_tripwire.billing_env.plant
}
