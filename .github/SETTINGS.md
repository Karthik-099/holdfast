# Repository settings

GitHub settings that a file in the repo cannot set by itself. A maintainer with admin rights runs these
commands once, from the repository root, with the GitHub CLI signed in (`gh auth status`).

**Order matters:** merge the change that adds `.github/rulesets/` and `.github/workflows/pr.yml` to `main`
first. Once the `main` ruleset is active, nobody can push to `main` directly any more.

```bash
R=Karthik-099/holdfast
```

## 1. Rulesets (branch and tag protection)

```bash
# main: no force push, no deletion, PR + review + required checks + linear history + CodeQL gate
gh api -X POST repos/$R/rulesets --input .github/rulesets/main.json
# v* tags can never be moved, deleted or force-pushed (no bypass, not even for admins): releases are immutable
gh api -X POST repos/$R/rulesets --input .github/rulesets/tags.json
# only admins can create v* tags, so only they can start a release
gh api -X POST repos/$R/rulesets --input .github/rulesets/tags-create.json
```

To change a ruleset later, edit the JSON in a PR, then update it in place:

```bash
gh api repos/$R/rulesets --jq '.[] | "\(.id)  \(.name)"'          # find the id
gh api -X PUT repos/$R/rulesets/<id> --input .github/rulesets/main.json
```

What `main.json` enforces:

| Rule | Effect |
| ---- | ------ |
| `deletion`, `non_fast_forward` | `main` can't be deleted or force-pushed |
| `required_linear_history` | no merge commits on `main` |
| `pull_request` | every change comes through a PR: 1 approval, code owner review, approvals dismissed on new pushes, the last push approved by someone other than its author, all conversations resolved; merge by squash or rebase only |
| `required_status_checks` (strict) | the checks below must pass on a branch that is up to date with `main`. `integration_id` 15368 is the GitHub Actions app, so only Actions can report these checks, not a commit status from somewhere else |
| `code_scanning` | the PR can't merge if CodeQL finds a new alert of high or critical security severity (or an error-level alert) |

Required checks (every one runs on every `pull_request` and `merge_group` event, without path filters):

| Check | Source |
| ----- | ------ |
| `CI passed` | `ci.yml`, job `ci-passed`: fails if any CI job failed or was cancelled |
| `DCO sign-off` | `pr.yml`, job `dco` |
| `PR title` | `pr.yml`, job `title` |
| `CodeQL (go)`, `CodeQL (javascript-typescript)`, `CodeQL (actions)` | `security.yml`, job `codeql` (matrix) |
| `Secret scan (gitleaks, full history)` | `security.yml`, job `gitleaks` |
| `Go vulnerabilities (govulncheck)` | `security.yml`, job `govulncheck` |
| `Trivy (dependencies, secrets, Dockerfile, Helm)` | `security.yml`, job `trivy-fs` |
| `Trivy (container image)` | `security.yml`, job `trivy-image` |
| `Dependency review` | `security.yml`, job `dependency-review` (skipped outside PRs, which counts as passing) |

`e2e.yml` and `load.yml` are path-filtered, so they are not required: a required check that never reports
would block the PR forever. If you rename a job, update `main.json` in the same PR.

**The bypass trade-off.** With one maintainer, nobody else can give the required approval (GitHub never lets
you approve your own PR). So the repository **admin** role may bypass `main.json`, in `pull_request` mode
only: an admin can merge a PR without the approval, but still can't push to `main` directly, force-push it or
delete it. The bypass covers every rule in the ruleset, required checks included, so tick "Merge without
waiting for requirements to be met" only after all checks are green. When a second maintainer joins, remove
the bypass so every PR needs a real second review:

```bash
jq '.bypass_actors = []' .github/rulesets/main.json > /tmp/main.json && gh api -X PUT repos/$R/rulesets/<id> --input /tmp/main.json
```

**Optional: require signed commits.** Off by default. Turn it on once every maintainer signs commits (SSH or
GPG key added to GitHub as a signing key). Contributors then have to sign too, and rebase merges made by
GitHub are not signed, so squash is the safer merge method with this on.

```bash
# jq '.rules += [{"type": "required_signatures"}]' .github/rulesets/main.json > /tmp/main-signed.json
# gh api -X PUT repos/$R/rulesets/<id> --input /tmp/main-signed.json
```

**Merge queue.** The required workflows already listen for `merge_group`, but GitHub offers the merge queue
only for repositories owned by an organization, and this one is owned by a personal account. If the repo
moves to an organization, add a `merge_queue` rule to `main.json`.

## 2. Security features

```bash
# secret scanning and push protection: block pushes that contain a known token format (already on; harmless to repeat)
gh api -X PATCH repos/$R --input - <<'EOF'
{"security_and_analysis": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}}}
EOF

# Optional: generic secrets (passwords, private keys) and checking whether found tokens are still live.
# These may need GitHub Secret Protection; on a free personal account the call can fail with 422. Skip it then.
gh api -X PATCH repos/$R --input - <<'EOF'
{"security_and_analysis": {"secret_scanning_non_provider_patterns": {"status": "enabled"}, "secret_scanning_validity_checks": {"status": "enabled"}}}
EOF

# Dependabot alerts: tell us when a dependency has a known vulnerability
gh api -X PUT repos/$R/vulnerability-alerts
# Dependabot security updates: open fix PRs for those alerts automatically (the DCO check skips Dependabot PRs)
gh api -X PUT repos/$R/automated-security-fixes
# private vulnerability reporting: the "Report a vulnerability" button that SECURITY.md points to
gh api -X PUT repos/$R/private-vulnerability-reporting
```

## 3. Merging and repository features

```bash
# squash and rebase only (matches the ruleset), squash commits use the PR title and keep each commit's
# Signed-off-by lines, branches are deleted after merge, "Update branch" button for the up-to-date rule,
# auto-merge once checks pass, sign-off required for commits made in the web editor, wiki and projects off
gh api -X PATCH repos/$R --input - <<'EOF'
{
  "allow_merge_commit": false,
  "allow_squash_merge": true,
  "allow_rebase_merge": true,
  "squash_merge_commit_title": "PR_TITLE",
  "squash_merge_commit_message": "COMMIT_MESSAGES",
  "delete_branch_on_merge": true,
  "allow_update_branch": true,
  "allow_auto_merge": true,
  "web_commit_signoff_required": true,
  "has_wiki": false,
  "has_projects": false
}
EOF

# Optional: Discussions for questions and ideas (SUPPORT.md links to it)
gh api -X PATCH repos/$R -F has_discussions=true
```

## 4. GitHub Actions

```bash
# GITHUB_TOKEN is read-only unless a workflow asks for more, and workflows can't approve PRs (already set; harmless to repeat)
gh api -X PUT repos/$R/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false

# workflows from a first-time contributor's fork wait for a maintainer to approve them (stops crypto-mining and
# probing PRs). Values: first_time_contributors_new_to_github (GitHub's default), first_time_contributors,
# all_external_contributors (strictest). Not fully sure of this endpoint: if it returns 404, set it in
# Settings > Actions > General > "Approval for running fork pull request workflows from contributors".
gh api -X PUT repos/$R/actions/permissions/fork-pr-contributor-approval -f approval_policy=first_time_contributors
```

Fork PRs never get repository secrets or a write token: every PR workflow here uses `pull_request` (not
`pull_request_target`) with `permissions: contents: read`, and the SonarCloud job is skipped for forks.

**Optional: allow only GitHub's own actions and the ones this repo uses.** Stops a compromised or typo-squatted
action from running even if a PR adds one. Trade-off: a PR that adds a new third-party action fails until its
owner is added here. Owner wildcards (`docker/*`) are used because some actions call their own helper actions
(for example trivy-action calls aquasecurity/setup-trivy). Run a workflow by hand afterwards
(`gh workflow run CI`) and check nothing is blocked.

```bash
gh api -X PUT repos/$R/actions/permissions -F enabled=true -f allowed_actions=selected
gh api -X PUT repos/$R/actions/permissions/selected-actions --input - <<'EOF'
{
  "github_owned_allowed": true,
  "verified_allowed": false,
  "patterns_allowed": [
    "anchore/*", "aquasecurity/*", "aws-actions/*", "azure/*", "docker/*", "golangci/*",
    "ossf/*", "sigstore/*", "SonarSource/*", "step-security/*"
  ]
}
EOF
# undo: gh api -X PUT repos/$R/actions/permissions -F enabled=true -f allowed_actions=all
```

**Optional: require every action to be pinned to a full commit SHA.** All workflows here already are, but the
setting also applies to actions that other actions call internally, which this repo does not control. Turn it
on, run each workflow once, and undo it if any run fails with a pinning error.

```bash
# allowed_actions=all, or selected if you restricted actions above (this call sets both fields)
gh api -X PUT repos/$R/actions/permissions -F enabled=true -f allowed_actions=all -F sha_pinning_required=true
# undo: same command with -F sha_pinning_required=false
```

## 5. Verify

Read-only; each line shows one setting took effect.

```bash
gh api repos/$R/rulesets --jq '.[] | "\(.id)  \(.target)  \(.enforcement)  \(.name)"'   # three rulesets, active
gh api repos/$R/rules/branches/main --jq '[.[].type] | unique'      # deletion, non_fast_forward, pull_request, ...
gh api repos/$R/rules/branches/main --jq '.[] | select(.type=="required_status_checks") | .parameters.required_status_checks[].context'
gh api repos/$R --jq '{allow_merge_commit, allow_squash_merge, allow_rebase_merge, squash_merge_commit_title,
  squash_merge_commit_message, delete_branch_on_merge, allow_update_branch, allow_auto_merge,
  web_commit_signoff_required, has_wiki, has_projects, has_discussions, security_and_analysis}'
gh api repos/$R/vulnerability-alerts --silent && echo "Dependabot alerts: on"   # a 404 error means off
gh api repos/$R/automated-security-fixes                           # {"enabled":true,...}
gh api repos/$R/private-vulnerability-reporting                    # {"enabled":true}
gh api repos/$R/actions/permissions                                # allowed_actions, sha_pinning_required
gh api repos/$R/actions/permissions/workflow                       # read, false
gh api repos/$R/actions/permissions/selected-actions               # if you restricted actions
gh api repos/$R/actions/permissions/fork-pr-contributor-approval   # approval_policy
```

A real test: open a draft PR with one commit that has no sign-off. `DCO sign-off` should fail, the merge
button should list the missing approval and checks, and the PR page should say merge commits are not allowed.
