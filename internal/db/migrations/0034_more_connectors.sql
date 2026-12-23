-- Connectors: Google Chat and Discord (notify), Azure DevOps work items (ticketing), Sumo Logic and Grafana Loki (SIEM).
ALTER TABLE connectors DROP CONSTRAINT IF EXISTS connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
  CHECK (kind IN ('jira','linear','github','slack','pagerduty','opsgenie','splunk','datadog','otlp',
                  'servicenow_incident','teams','email','sentinel','elastic','chronicle','servicenow','change_webhook',
                  'google_chat','discord','azure_devops','sumologic','loki'));
