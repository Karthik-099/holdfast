## What and why

<!-- One or two sentences: the problem and how this change solves it. Link the issue: Fixes #123 -->

## How it was tested

- [ ] `make pr-check` passes locally
- [ ] `make test` (with PostgreSQL) passes, or this change does not touch Go code
- [ ] New behaviour has a test (or the reason it cannot is written here)

## Checklist

- [ ] One change in this PR; the title says what it does (it becomes the commit subject)
- [ ] Every commit is signed off (`git commit -s`, see CONTRIBUTING.md, DCO)
- [ ] Docs, example config or Helm values updated if behaviour or settings changed
- [ ] No secrets, real credentials or customer data in code, tests or fixtures
- [ ] Any new GitHub Action is pinned to a commit SHA with least-privilege `permissions:`

## Risk

- [ ] Touches auth, secrets, row-level security or the runner protocol (needs a second look)
- [ ] Database migration (forward-only, safe to run while the old version is serving)
- [ ] Changes a config key, API field or Helm value (documented in README / example config)
- [ ] Breaking change for users (described above, with the upgrade path)
