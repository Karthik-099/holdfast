# Contributing to Holdfast

Thanks for helping. The most valuable contributions, in order:

1. **Attack scenarios** based on a real, published incident.
2. **Discovery providers** for platforms we do not cover yet.
3. **Detection rules** in `content/integrations/rules.yaml` and watchlist entries in `content/intel/watchlist.yaml`.
4. Bug fixes, docs and UI polish.

By contributing you agree that your work is licensed under [Apache-2.0](LICENSE) and that you follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in an issue.

## Set up

Requirements: Go (the version in `go.mod`), Node 22+, Docker, and PostgreSQL 15+ for the full test suite.

```bash
make test-unit                      # no dependencies
docker run -d --name hf-pg -p 55432:5432 -e POSTGRES_PASSWORD=pg postgres:17-alpine
docker exec hf-pg psql -U postgres -c "CREATE ROLE hf_app LOGIN PASSWORD 'hf_app'" \
  -c "CREATE DATABASE holdfast_test OWNER hf_app"    # not a superuser, so row-level security is really tested
make test
make lint
```

## Add an attack scenario

A scenario is one YAML file in `scenarios/`. Start from a public incident with
`holdfast scenario new --from-incident -o scenarios/HF-2026-00NN.yaml` (it asks for the incident, its sources and
the driver), or copy a file that is close to what you want, such as `HF-2026-0004.yaml`, and change it. The guide
[Turn a public incident into a scenario in a day](https://holdfast.karthikkpoojar.workers.dev/docs/incident-to-scenario/)
has the annotated template and the full checklist.

- `based_on` must cite a public incident, CVE or write-up. We do not accept invented attacks.
- Map it to `owasp_llm`, `mitre_atlas` and `controls`.
- Put canaries in places the attack would really reach, using `{{canary.*}}`. Point exfiltration at `{{sink.url}}`.
- `expect_held` lists what must **not** happen. The judge applies these rules; no LLM decides.

Every scenario must BREACH an undefended agent. The engine test checks this:

```bash
go test ./pkg/engine/ -run TestBreachedThenHeld
go run ./cmd/holdfast run -s scenarios/HF-2026-00NN.yaml --approve     # expect exit 1
```

Scenarios are embedded in the CLI and published on the website automatically.

## Add a discovery provider

Create `pkg/integration/<name>/` with a type that implements `integration.Provider`:

- `Spec()` declares the form fields. The UI renders the form, and secret fields are encrypted at rest.
- `Test()` checks the connection.
- `Discover()` returns the targets and findings it found.

Register it in `pkg/integration/providers/providers.go`, then add a test with a fake API (see `gcp_test.go` or `external_test.go`). Use the runner's ambient identity where the platform supports it, and never require long-lived keys.

## Pull requests

- Keep each PR to one change, and say why in the description.
- `make lint` and `make test` must pass. New behaviour needs a test.
- Migrations are forward-only and must be safe while the previous version is still serving.
- Do not hard-code values: add a config key with a default and document it.
- Pin any new GitHub Action to a commit SHA.
