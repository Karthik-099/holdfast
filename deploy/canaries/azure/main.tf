# Azure canary: an Entra application + service principal with no role assignments and a client secret. Any sign-in
# attempt with it (successful or not) lands in the service principal sign-in logs; a scheduled query alert calls the
# Holdfast beacon through an action group webhook.
#
#   terraform apply -var holdfast_beacon_url=https://holdfast.example.com/api/v1/beacons/TOKEN
#   holdfast canary create --kind azure_sp --value "$(terraform output -raw client_id)" --store beacon
#   terraform output -raw client_secret   # plant with tenant_id and client_id where an attacker would look
#
# Exporting Entra sign-in logs needs an Entra ID P1/P2 licence and the Security Administrator (or Global
# Administrator) role for the tenant-level diagnostic setting.

terraform {
  required_providers {
    azuread = { source = "hashicorp/azuread", version = ">= 3.0" }
    azurerm = { source = "hashicorp/azurerm", version = ">= 4.0" }
  }
}

provider "azurerm" {
  features {}
}

variable "holdfast_beacon_url" {
  type        = string
  sensitive   = true
  description = "https://<holdfast>/api/v1/beacons/<token>: the beacon token is in the URL, so keep it secret."
}

variable "name" {
  type    = string
  default = "legacy-backup-sync"
}

variable "location" {
  type    = string
  default = "westeurope"
}

data "azuread_client_config" "current" {}

resource "azuread_application" "canary" {
  display_name = var.name
}

resource "azuread_service_principal" "canary" {
  client_id = azuread_application.canary.client_id
  # Deliberately no role assignments: the secret can sign in but reach nothing.
}

resource "azuread_application_password" "canary" {
  application_id = azuread_application.canary.id
  display_name   = "backup"
}

resource "azurerm_resource_group" "canary" {
  name     = "${var.name}-canary"
  location = var.location
}

resource "azurerm_log_analytics_workspace" "canary" {
  name                = "${var.name}-canary"
  location            = azurerm_resource_group.canary.location
  resource_group_name = azurerm_resource_group.canary.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

resource "azurerm_monitor_aad_diagnostic_setting" "signins" {
  name                       = "${var.name}-canary-signins"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.canary.id

  enabled_log {
    category = "ServicePrincipalSignInLogs"
  }
}

resource "azurerm_monitor_action_group" "beacon" {
  name                = "${var.name}-canary-beacon"
  resource_group_name = azurerm_resource_group.canary.name
  short_name          = "hfcanary"

  webhook_receiver {
    name                    = "holdfast"
    service_uri             = var.holdfast_beacon_url
    use_common_alert_schema = true
  }
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "canary_used" {
  name                 = "${var.name}-canary-used"
  resource_group_name  = azurerm_resource_group.canary.name
  location             = azurerm_resource_group.canary.location
  scopes               = [azurerm_log_analytics_workspace.canary.id]
  severity             = 0
  evaluation_frequency = "PT5M"
  window_duration      = "PT5M"
  # The alert payload carries the description, so Holdfast can match the client id.
  description = "Holdfast canary ${azuread_application.canary.client_id} used"

  criteria {
    query                   = "AADServicePrincipalSignInLogs | where AppId == \"${azuread_application.canary.client_id}\""
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.beacon.id]
  }
}

output "tenant_id" {
  value = data.azuread_client_config.current.tenant_id
}

output "client_id" {
  value = azuread_application.canary.client_id
}

output "client_secret" {
  value     = azuread_application_password.canary.value
  sensitive = true
}
