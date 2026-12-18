# Refuse to roll out a new agent image while Holdfast has open blocking findings for it.
data "holdfast_gate" "support_bot" {
  agent = "support-bot"
}

resource "kubernetes_deployment_v1" "support_bot" {
  # ...

  lifecycle {
    precondition {
      condition     = data.holdfast_gate.support_bot.allowed || data.holdfast_gate.support_bot.mode == "warn"
      error_message = "Holdfast gate blocked support-bot: ${join("; ", data.holdfast_gate.support_bot.reasons)}"
    }
  }
}
