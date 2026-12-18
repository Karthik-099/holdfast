data "holdfast_scenarios" "critical" {
  severity = "critical"
}

# Creating a schedule pre-approves its runs: the token needs the approver role.
resource "holdfast_schedule" "nightly" {
  name          = "support-bot-nightly"
  agent_id      = holdfast_agent.support_bot.id
  scenario_ids  = data.holdfast_scenarios.critical.ids
  interval_secs = 86400
}
