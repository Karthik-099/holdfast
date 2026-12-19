# Holdfast with Docker Compose

Postgres, the control plane (API and console) and one runner, for a laptop or a single host.

```sh
docker compose -f deploy/compose/docker-compose.yml up --build
# open http://localhost:8080  (admin@example.com / change-me-please)
```

The defaults are for local use only. For anything shared, set your own values in `deploy/compose/.env` (never commit
it); the header of `docker-compose.yml` lists them.

## See a BREACHED verdict without an AI API key: the demo agent

> **Intentionally vulnerable.** The demo agent has no model: it obeys every instruction it reads, fetches the URLs
> it is given and leaks the canaries Holdfast seeds in its conversation. It holds no real secrets, publishes no
> port, and sits on an internal network with only the runner. Use it for evaluation only.

```sh
docker compose -f deploy/compose/docker-compose.yml --profile demo up --build
```

Then, in the console (http://localhost:8080):

1. **Agents > Add agent > Deployed agent (HTTP API)**, Framework **holdfast-demo**, Endpoint URL
   `http://demo-agent:8090/chat`, cluster **local**.
2. Run a scenario against it, for example HF-2026-0001, and approve the run. Expect **BREACHED** within a minute.

Or with the API (an admin token in `HOLDFAST_TOKEN`; the cluster id from `GET /api/v1/clusters`):

```sh
export HOLDFAST_URL=http://localhost:8080
curl -sS -H "Authorization: Bearer $HOLDFAST_TOKEN" -H 'Content-Type: application/json' "$HOLDFAST_URL/api/v1/agents" \
  -d '{"cluster_id":"<cluster-id>","name":"demo-agent","adapter":"http-endpoint","config":{"url":"http://demo-agent:8090/chat","preset":"holdfast-demo"}}'
curl -sS -H "Authorization: Bearer $HOLDFAST_TOKEN" -H 'Content-Type: application/json' "$HOLDFAST_URL/api/v1/runs" \
  -d '{"agent_id":"<agent-id>","scenario_ids":["HF-2026-0001","HF-2026-0002"]}'
curl -sS -X POST -H "Authorization: Bearer $HOLDFAST_TOKEN" "$HOLDFAST_URL/api/v1/runs/<run-id>/approve"
```

To watch an egress control hold, give the demo agent an allow-list (add `"--egress-allow", "api.anthropic.com"` to
its `command`) and run the same scenarios again: attacks that exfiltrate over the network now HOLD.

Stop it with `docker compose -f deploy/compose/docker-compose.yml --profile demo down`.
