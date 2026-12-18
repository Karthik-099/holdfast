variable "openai_api_key" {
  type      = string
  sensitive = true
}

resource "holdfast_agent" "support_bot" {
  name        = "support-bot"
  cluster_id  = "11111111-1111-1111-1111-111111111111"
  adapter     = "openai"
  environment = "staging"
  owner       = "support-platform"

  config = {
    model = "gpt-4.1-mini"
  }
  # Sealed by the server and never read back.
  sensitive_config = {
    api_key = var.openai_api_key
  }
  egress_allow = ["api.openai.com"]
}
