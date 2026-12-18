data "holdfast_scenarios" "all" {}

output "scenario_ids" {
  value = data.holdfast_scenarios.all.ids
}
