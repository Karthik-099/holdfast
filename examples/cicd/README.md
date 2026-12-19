# CI/CD release gates

Every template asks the Holdfast control plane one question, "may this agent ship?", through
`GET /api/v1/gate?agent=NAME[&severity=LEVEL]` (directly or via `holdfast gate`), and fails closed:
a blocked agent, an unreachable server or a bad token all stop the release. Only `"allowed": true`
passes (or `"mode": "warn"` while you roll the gate out, the same rule `holdfast gate` uses).

The answer is a `GateDecision`:

```json
{"agent":"support-bot","known":true,"allowed":false,"reasons":["open critical finding exfil-canary-email"],
 "blocking":["exfil-canary-email"],"retest":[],"mode":"enforce"}
```

| Platform | File | How it calls the gate |
|---|---|---|
| Argo Rollouts | `argo-rollouts/analysis-template.yaml` | `web` metric, `successCondition: result.allowed == true` |
| Flagger | `flagger/canary.yaml`, `flagger/loadtester-patch.yaml` | `pre-rollout` + `confirm-promotion` webhooks via flagger-loadtester |
| GitLab CI | `gitlab/templates/holdfast-gate.yml` | CI/CD component with `spec:inputs`, runs `holdfast gate` |
| Jenkins | `jenkins/vars/holdfastGate.groovy` | shared library step, runs `holdfast gate` |
| Azure DevOps | `azure-devops/holdfast-gate.yml` | steps template, runs `holdfast gate` |
| GitHub Actions | `action.yml` at the repo root | attacks the agent in CI; add `holdfast gate` as a later step |

## Token

Create a token that can do nothing but read gate decisions (Settings > Service accounts, scope `gate:read`)
and store it in the platform's secret store: a Kubernetes Secret, a masked and protected GitLab variable,
a Jenkins "Secret text" credential, or an Azure DevOps secret variable. The templates pass it only through
an environment variable or a masked argument; none of them echo it. Prefer `https://` for `HOLDFAST_URL`:
the CLI warns when a token would travel over plain http to a non-loopback host.

## Pin the CLI

The CLI templates install the latest release with `install.sh`, which verifies checksums (and the Sigstore
signature when `cosign` is on PATH). Pin `version` to a release tag in production, and set
`HOLDFAST_REQUIRE_SIGNATURE=1` where cosign is available.
