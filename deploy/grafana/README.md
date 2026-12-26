# Grafana dashboards for Holdfast Evaluate

Two dashboards and the provisioning files to load them into **your own Grafana**, inside your own network.
Nothing here talks to a Holdfast-hosted service: Grafana reads your Prometheus, and your Prometheus scrapes
`holdfast-server` (and, for the second dashboard, your LiveKit server).

| File | What it shows |
|---|---|
| `dashboards/holdfast-evaluate.json` | Holdfast Evaluate: pass rate by agent and suite, response latency p95, barge-in reaction p95, undecided conversations, production calls ingested by vendor, drift (PSI) and metrics drifting, eval runs by outcome. |
| `dashboards/livekit-voice-agent.json` | LiveKit voice agent + Holdfast: LiveKit rooms, participants, packet loss, jitter and RTT next to the same Holdfast panels, so a latency regression can be told apart from a network one. |
| `provisioning/datasources/holdfast-prometheus.yaml` | A Prometheus datasource. Change `url` to your Prometheus. |
| `provisioning/dashboards/holdfast.yaml` | A file provider that loads every JSON in `/var/lib/grafana/dashboards/holdfast` into a **Holdfast** folder. |

Both dashboards choose the datasource through a `datasource` variable, so they work with any Prometheus-compatible
datasource (Prometheus, Thanos, Mimir, VictoriaMetrics, Amazon Managed Prometheus, Grafana Cloud) whatever its uid.

## 1. Expose the metrics

Holdfast serves Prometheus metrics on its own listener, never on the API port:

```yaml
# holdfast.yaml (or HOLDFAST_METRICS_ADDR / HOLDFAST_METRICS_TOKEN)
metrics:
  addr: ":9464"
  token: "<long random string>"   # scrapers send Authorization: Bearer <token>
```

With Helm: `metrics.enabled=true`, `metrics.tokenSecret` and `metrics.serviceMonitor.enabled=true`.

The evaluation series are named `holdfast_eval_*` (defined in `internal/server/evalrunner.go`):

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `holdfast_eval_pass_rate` | gauge | `agent`, `suite` | Pass rate of the latest finished run |
| `holdfast_eval_latency_p95_ms` | gauge | `agent`, `suite` | Response latency p95 of the latest run |
| `holdfast_eval_barge_in_reaction_ms` | gauge | `agent`, `suite` | Barge-in reaction p95 of the latest run |
| `holdfast_eval_conversations_total` | counter | `source` (`sim`, `prod`), `passed` (`true`, `false`) | Scored conversations stored |
| `holdfast_eval_undecided_total` | counter | `source` | Conversations whose rubric was undecided (never a pass) |
| `holdfast_eval_ingested_calls_total` | counter | `vendor` | Production calls ingested |
| `holdfast_eval_drift_psi` | gauge | `agent`, `metric` | PSI of a production metric, last 7 days against the 28 before, at its latest check |
| `holdfast_eval_runs_total` | counter | `outcome` (`done`, `import`, `failed`) | Finished eval runs |

Gauges are set on the replica that finished the run, so the dashboards take `max` across replicas; counters are
summed. The drift gauge updates whenever drift is checked (the console's Evaluate overview, or
`GET /api/v1/eval/drift`).

LiveKit's own server exposes `livekit_room_total`, `livekit_participant_total`, and the histograms
`livekit_packet_loss_percent`, `livekit_jitter_us` and `livekit_rtt_ms` (labels `direction`, `source`, `type`,
`country`, plus `node_id`) when `prometheus_port` is set in its config. LiveKit Cloud does not expose these; use
the Holdfast panels alone there.

A scrape config, if you do not use the ServiceMonitor:

```yaml
scrape_configs:
  - job_name: holdfast
    authorization: { credentials_file: /etc/prometheus/holdfast-metrics-token }
    static_configs: [{ targets: ["holdfast-metrics.holdfast.svc:9464"] }]
  - job_name: livekit
    static_configs: [{ targets: ["livekit.livekit.svc:6789"] }]   # your prometheus_port
```

## 2. Load the dashboards

Pick the way your Grafana is already managed.

### File provisioning (Docker, VM)

```sh
docker run -d -p 3000:3000 \
  -v "$PWD/deploy/grafana/provisioning:/etc/grafana/provisioning" \
  -v "$PWD/deploy/grafana/dashboards:/var/lib/grafana/dashboards/holdfast" \
  grafana/grafana
```

On an existing VM, copy `provisioning/*` under `/etc/grafana/provisioning/` and the JSON files to
`/var/lib/grafana/dashboards/holdfast`, then restart Grafana.

### Terraform (`grafana/grafana` provider)

```hcl
resource "grafana_folder" "holdfast" { title = "Holdfast" }

resource "grafana_dashboard" "holdfast" {
  for_each    = fileset("${path.module}/deploy/grafana/dashboards", "*.json")
  folder      = grafana_folder.holdfast.uid
  config_json = file("${path.module}/deploy/grafana/dashboards/${each.value}")
  overwrite   = true
}
```

### Kubernetes with the Grafana Helm chart (dashboard sidecar)

The `grafana/grafana` and `kube-prometheus-stack` charts run a sidecar that loads every ConfigMap with the label
`grafana_dashboard: "1"` (the default `sidecar.dashboards.label`):

```sh
kubectl -n monitoring create configmap holdfast-dashboards \
  --from-file=deploy/grafana/dashboards/
kubectl -n monitoring label configmap holdfast-dashboards grafana_dashboard=1
# optional: put them in a folder
kubectl -n monitoring annotate configmap holdfast-dashboards grafana_folder=Holdfast
```

The folder annotation needs `sidecar.dashboards.folderAnnotation: grafana_folder` in the chart values.

### Import by hand

Dashboards > New > Import, upload a JSON file and pick your Prometheus datasource.

## 3. Keep it private

- Grafana, Prometheus and Holdfast stay inside your VPC. Put Grafana behind your SSO (Grafana's OIDC or SAML) and
  an internal load balancer, or allow-list the office or VPN ranges in a security group or NetworkPolicy.
- Protect the metrics listener with `metrics.token` and a NetworkPolicy that only lets Prometheus reach it.
- The metrics carry agent and suite names and numbers, never transcripts, audio or caller data.

## 4. Send the same metrics to Datadog

Two options, both run in your network and push to Datadog with your own API key.

**Datadog Agent, OpenMetrics check** (`conf.d/openmetrics.d/conf.yaml`, or pod annotations on Kubernetes):

```yaml
instances:
  - openmetrics_endpoint: http://holdfast-metrics.holdfast.svc:9464/metrics
    namespace: holdfast
    metrics: ["holdfast_eval_.*", "holdfast_runs_total", "holdfast_halts_active"]
    headers: { Authorization: "Bearer <metrics token>" }
    histogram_buckets_as_distributions: true
  - openmetrics_endpoint: http://livekit.livekit.svc:6789/metrics
    namespace: livekit
    metrics: ["livekit_.*"]
```

**OpenTelemetry Collector** (contrib build) with the Prometheus receiver and the Datadog exporter:

```yaml
receivers:
  prometheus:
    config:
      scrape_configs:
        - job_name: holdfast
          authorization: { credentials: "${env:HOLDFAST_METRICS_TOKEN}" }
          static_configs: [{ targets: ["holdfast-metrics.holdfast.svc:9464"] }]
exporters:
  datadog:
    api: { key: "${env:DD_API_KEY}", site: datadoghq.com }
service:
  pipelines:
    metrics: { receivers: [prometheus], exporters: [datadog] }
```

The same Collector can export to any OTLP backend (Grafana Cloud, New Relic, Honeycomb, Elastic) by swapping the
exporter.
