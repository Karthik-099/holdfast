# Terraform provider for Holdfast

Manage a self-hosted Holdfast control plane as code, and stop a deploy when the gate blocks an agent.

| | |
|---|---|
| `holdfast_agent` | Live agent registered for attack runs (adapter, config, secrets, sandbox, egress) |
| `holdfast_schedule` | Recurring pre-approved attack run (agent or cluster+target, scenarios, `interval_secs`) |
| `holdfast_tripwire` | Decoy URL / API key / document / MCP server; exposes the text to plant |
| `holdfast_connector` | Jira, Slack, PagerDuty, SIEM, ... delivery connector |
| `holdfast_notifier` | Webhook notifier (no update API: changes replace it) |
| `holdfast_canary` | Canary credential (fake cloud/API key, ...); `value`/`plant` captured once at create |
| `holdfast_canary_placement` | Plants a canary in a secret store via a runner (vault, AWS, Azure, GCP, Kubernetes, ...) |
| `data.holdfast_scenarios` | Scenario library, optionally by severity |
| `data.holdfast_gate` | `allowed` / `reasons` / `blocking` for an agent, for a `precondition` |

Docs: [`docs/`](docs) (tfplugindocs layout). Examples: [`examples/`](examples).

## Configure

```hcl
provider "holdfast" {
  server_url = "https://holdfast.example.com" # or HOLDFAST_URL
  # token from HOLDFAST_TOKEN (Settings → API tokens)
}
```

Roles: agents, connectors and notifiers need **admin**; schedules need **approver** (creating one is the approval);
tripwires need **operator** (delete: admin); data sources need **viewer**.

## Build and test

```sh
cd terraform-provider-holdfast
go build ./... && go vet ./... && go test ./...   # tests run Terraform against an in-memory fake of the API
```

The tests use `terraform-plugin-testing` with `resource.UnitTest`, so they need a `terraform` binary on PATH (or let
the harness download one) but no Holdfast server.

## Use a local build

```sh
go install .
cat >> ~/.terraformrc <<'RC'
provider_installation {
  dev_overrides { "karthik-099/holdfast" = "/home/you/go/bin" }
  direct {}
}
RC
```

Regenerate docs after a schema change: `go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-name holdfast`.

## Notes

- Secret settings go in `sensitive_config`. The server seals them and never returns them, so Terraform cannot see
  drift in them, and removing a key does not clear the stored secret (the API treats a blank secret as "keep").
- Schedules run on a fixed interval (`interval_secs`); the API has no cron expression. Only `enabled` changes in place.
- The API has no GET-by-id for schedules, connectors, notifiers or tripwires; the provider reads the list and picks
  the id.
