## What and why

<!-- One or two sentences: the problem and how this change solves it. -->

## How it was tested

- [ ] `make lint` and `make test` pass locally
- [ ] New behaviour has a test (or the reason it cannot is written here)

## Risk

- [ ] Touches auth, secrets, row-level security or the runner protocol (needs a second look)
- [ ] Database migration (forward-only, safe to run while the old version is serving)
- [ ] Changes a config key, API field or Helm value (documented in README / example config)
