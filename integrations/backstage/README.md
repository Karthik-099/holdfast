# Holdfast for Backstage

No plugin to install: Holdfast plugs into Backstage with configuration and a software template.

| File | What it does |
|---|---|
| `app-config.holdfast.yaml` | Proxy endpoints: `/holdfast` (GET only, read-scoped token) and `/holdfast-agents` (POST to `/api/v1/agents`, for the template) |
| `template/template.yaml` | Scaffolder template "Register an AI agent with Holdfast" |
| `template/skeleton/` | `catalog-info.yaml` with the annotations below, `holdfast/agent.yaml`, and `.github/workflows/holdfast.yml` running the Holdfast GitHub Action |

## Setup

1. In Holdfast, create two service-account tokens (Settings > Service accounts):
   - `HOLDFAST_READ_TOKEN`: scope `read`, for dashboards and plugins.
   - `HOLDFAST_REGISTER_TOKEN`: an Admin service account dedicated to Backstage (creating agents needs Admin).
2. Put both in the Backstage backend's environment (a Kubernetes Secret, your vault), never in app-config.
3. Merge `app-config.holdfast.yaml` into `app-config.yaml`, replacing `holdfast.example.com`.
4. Install `@roadiehq/scaffolder-backend-module-http-request` for the `http:backstage:request` action.
5. Register `template/template.yaml` as a catalog location. Limit who may run it with the permission framework:
   anyone who can run it can create agents in Holdfast through the proxy.

## Entity annotations

| Annotation | Value | Used for |
|---|---|---|
| `holdfast.dev/agent-id` | Holdfast agent UUID, as returned by `POST /api/v1/agents` | linking the entity to `/agents/{id}` in Holdfast and to `GET /api/proxy/holdfast/agents/{id}` |
| `holdfast.dev/agent` | Holdfast agent name | the release gate (`GET /api/v1/gate?agent=NAME`) and the admission webhook's workload label of the same key |
| `holdfast.dev/team` | owning team, e.g. `group:default/payments` | routing findings; defaults to `spec.owner` |

```yaml
apiVersion: backstage.io/v1alpha1
kind: Component
metadata:
  name: support-bot
  annotations:
    holdfast.dev/agent-id: 7d2f0c1e-0000-4000-8000-000000000001
    holdfast.dev/agent: support-bot
    holdfast.dev/team: group:default/payments
spec:
  type: service
  lifecycle: production
  owner: group:default/payments
```

`holdfast scan` reads `catalog-info.yaml` `spec.owner` (and `CODEOWNERS`, which wins where it matches) to put an
owner on each workspace finding.

## What the template does

1. `POST /api/proxy/holdfast-agents` with `{name, description, owner, environment, cluster_id, adapter:
   "http-endpoint", config: {url}}`. Holdfast answers `{"id": "..."}`; a duplicate name is a 409 and stops the run.
2. Renders the skeleton with that id in `holdfast.dev/agent-id`, publishes it to GitHub and registers it in the
   catalog.
3. The generated workflow attacks the agent described in `holdfast/agent.yaml` on every pull request and fails on
   BREACHED. Add the repository secret `AGENT_TOKEN` if the staging endpoint needs a credential, and pin the
   action to a release commit SHA.
