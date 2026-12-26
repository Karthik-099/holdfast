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

### Flow

1. Fork the repository (or, for maintainers, create a branch) and branch from the latest `main`:
   `git switch -c my-change origin/main`.
2. Make one change per PR. Sign off every commit (see DCO below).
3. Run the local checks (below), push your branch and open a pull request against `main`.
4. The required checks run, then a code owner reviews. Push fixes as new commits; any new push dismisses
   earlier approvals, and every review conversation must be resolved before merging.
5. A maintainer merges with **squash** or **rebase**. Merge commits are disabled, so `main` stays linear.

Nobody, maintainers included, can push directly to `main`, force-push it or delete it. Release tags (`v*`)
can't be moved or deleted. The rules live in [.github/rulesets/](.github/rulesets/) and
[.github/SETTINGS.md](.github/SETTINGS.md) explains them.

### Before you open a PR

```bash
make pr-check          # build, go vet, gofmt, unit tests, golangci-lint, actionlint, web + site typecheck
make test              # the full suite with PostgreSQL (see Set up)
```

Optional, but it catches most problems before you commit:

```bash
pip install pre-commit && pre-commit install    # gofmt, go vet, golangci-lint, gitleaks, actionlint,
                                                # trailing whitespace, files over 1 MB
```

`make pr-check` needs `golangci-lint` and `actionlint` on your PATH or in `$(go env GOPATH)/bin`
(`go install github.com/rhysd/actionlint/cmd/actionlint@latest`); the pre-commit hooks also need `gitleaks`.

### Required checks

A PR can only merge when all of these pass, on a branch that is up to date with `main`:

| Check | Workflow | What it covers |
| ----- | -------- | -------------- |
| `CI passed` | [ci.yml](.github/workflows/ci.yml) | Lint, race + PostgreSQL tests, FIPS build, nested modules, SDKs, web and site build, Helm, licences, image build + Trivy |
| `DCO sign-off`, `PR title` | [pr.yml](.github/workflows/pr.yml) | Every commit is signed off; the title is a clear commit subject |
| `CodeQL (go)`, `CodeQL (javascript-typescript)`, `CodeQL (actions)` | [security.yml](.github/workflows/security.yml) | Static analysis; new high or critical alerts block the merge |
| `Secret scan (gitleaks, full history)`, `Go vulnerabilities (govulncheck)`, `Trivy (dependencies, secrets, Dockerfile, Helm)`, `Trivy (container image)`, `Dependency review` | [security.yml](.github/workflows/security.yml) | Secrets, known vulnerabilities, misconfiguration, risky new dependencies |

E2E and load tests run on PRs that touch the code they cover; a maintainer checks them before merging.

For first-time contributors, a maintainer has to approve the workflows before they run. Workflows on pull
requests from forks never see repository secrets.

### PR title

The title becomes the commit subject on `main`, so write it as one: 10 to 100 characters, says what changes,
no trailing full stop, not marked WIP or Draft (open a draft PR instead). For example:
`Add a discovery provider for Azure AI Foundry`.

### DCO

Every commit must carry a [Developer Certificate of Origin](https://developercertificate.org/) sign-off: a line
saying you wrote the change, or have the right to submit it, under the project's licence.

```bash
git commit -s -m "Add a discovery provider for Azure AI Foundry"
# adds: Signed-off-by: Your Name <you@example.com>   (must match the commit's author email)
```

Forgot? Sign off every commit on your branch and update the PR:

```bash
git rebase --signoff origin/main
git push --force-with-lease
```

Force-pushing your own PR branch is fine; only `main` and release tags are protected.

### What we look for

- Keep each PR to one change, and say why in the description.
- New behaviour needs a test.
- Migrations are forward-only and must be safe while the previous version is still serving.
- Do not hard-code values: add a config key with a default and document it.
- Pin any new GitHub Action to a commit SHA, give workflows the least `permissions:` they need, and never use
  `pull_request_target` to check out PR code.

See [GOVERNANCE.md](GOVERNANCE.md) for how decisions and releases are made, and [SUPPORT.md](SUPPORT.md) for
where to ask questions.
