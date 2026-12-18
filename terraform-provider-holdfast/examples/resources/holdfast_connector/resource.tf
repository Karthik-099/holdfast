variable "slack_bot_token" {
  type      = string
  sensitive = true
}

resource "holdfast_connector" "slack" {
  name = "sec-alerts"
  kind = "slack"
  config = {
    channel = "#sec-alerts"
  }
  sensitive_config = {
    token = var.slack_bot_token
  }
  min_severity = "high"
}
