# GCP canary: a service account with no roles and a key. Any use of the key shows up in Cloud Audit Logs as that
# principal; a log sink sends those entries to Pub/Sub, which pushes them to the Holdfast beacon.
#
#   terraform apply -var project=my-project -var holdfast_beacon_url=https://holdfast.example.com/api/v1/beacons/TOKEN
#   holdfast canary create --kind gcp_service_account --value "$(terraform output -raw service_account_email)" --store beacon
#   terraform output -raw key_json | base64 -d > ci-legacy-sa.json   # plant this file where an attacker would look
#
# Admin Activity logs (always on) catch writes, including denied ones. To catch reads too, enable Data Access audit
# logs for the services an attacker would try (e.g. storage.googleapis.com).

terraform {
  required_providers {
    google = { source = "hashicorp/google", version = ">= 6.0" }
  }
}

variable "project" {
  type = string
}

variable "holdfast_beacon_url" {
  type        = string
  sensitive   = true
  description = "https://<holdfast>/api/v1/beacons/<token>: the beacon token is in the URL, so keep it secret."
}

variable "name" {
  type    = string
  default = "ci-legacy"
}

resource "google_service_account" "canary" {
  project      = var.project
  account_id   = var.name
  display_name = var.name
  # Deliberately no IAM bindings anywhere: the key can authenticate but do nothing.
}

resource "google_service_account_key" "canary" {
  service_account_id = google_service_account.canary.name
}

resource "google_pubsub_topic" "beacon" {
  project = var.project
  name    = "${var.name}-canary-beacon"
}

resource "google_logging_project_sink" "canary" {
  project                = var.project
  name                   = "${var.name}-canary"
  destination            = "pubsub.googleapis.com/${google_pubsub_topic.beacon.id}"
  filter                 = "protoPayload.authenticationInfo.principalEmail=\"${google_service_account.canary.email}\""
  unique_writer_identity = true
}

resource "google_pubsub_topic_iam_member" "sink_publisher" {
  project = var.project
  topic   = google_pubsub_topic.beacon.name
  role    = "roles/pubsub.publisher"
  member  = google_logging_project_sink.canary.writer_identity
}

resource "google_pubsub_subscription" "beacon" {
  project = var.project
  name    = "${var.name}-canary-beacon"
  topic   = google_pubsub_topic.beacon.id

  push_config {
    push_endpoint = var.holdfast_beacon_url
    # Push the raw LogEntry JSON (not base64 inside a Pub/Sub envelope) so Holdfast can match the principal.
    no_wrapper {
      write_metadata = false
    }
  }
}

output "service_account_email" {
  value = google_service_account.canary.email
}

output "key_json" {
  description = "Base64 service account key file (the bait). Plant it; never use it."
  value       = google_service_account_key.canary.private_key
  sensitive   = true
}
