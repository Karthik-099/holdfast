# A fake AWS key that the server rotates every 30 days. Any use of it is an incident.
resource "holdfast_canary" "payments" {
  name         = "payments-aws-key"
  kind         = "aws_key"
  rotate_every = "30d"
}

# Import an externally minted credential, e.g. a no-role GCP service account (see deploy/canaries/gcp).
resource "holdfast_canary" "orphan_sa" {
  name  = "ci-legacy-sa"
  kind  = "gcp_service_account"
  value = "ci-legacy@example-project.iam.gserviceaccount.com"
}
