# Governance

Holdfast is a small project with one maintainer today. This page says who decides what, how that can change,
and how releases are made.

## Maintainers

| Maintainer | GitHub | Areas |
| ---------- | ------ | ----- |
| Karthik    | [@Karthik-099](https://github.com/Karthik-099) | Everything |

Maintainers review and merge pull requests, triage issues, cut releases and handle security reports.
[CODEOWNERS](.github/CODEOWNERS) lists who must review each part of the code.

## How decisions are made

- Most changes are decided in the pull request: a maintainer approves it, every required check passes, and
  it is merged.
- Larger changes (a new public API, a breaking config change, a new dependency that ships in the binary, a
  change to the security model) start as an issue so the design can be discussed before code is written.
- If people disagree, the maintainers try to reach agreement in the issue. If they cannot, the lead
  maintainer decides and writes down why.
- Security reports follow [SECURITY.md](SECURITY.md) and are handled in private until a fix is released.

## Becoming a maintainer

Anyone who contributes steadily can become a maintainer. What we look for:

- Several merged, non-trivial pull requests over a few months.
- Helpful reviews and issue triage.
- Good judgement about security, compatibility and scope.

An existing maintainer proposes the person in an issue. If no maintainer objects within two weeks, they are
added to this file and to CODEOWNERS for the areas they will own. A maintainer who has been inactive for six
months may be moved to emeritus; they can come back by asking.

## Releases

Releases are driven by tags.

1. A maintainer makes sure `main` is green.
2. They add release notes in `.github/releases/vX.Y.Z.md` through a normal pull request.
3. They create and push an annotated tag `vX.Y.Z` on the merged commit. Only repository admins can create `v*` tags.
4. The [Release workflow](.github/workflows/release.yml) builds, signs and publishes everything from that tag.

Tags are immutable: once pushed, a `v*` tag cannot be moved, deleted or force-pushed (see
[.github/rulesets/](.github/rulesets/)). A bad release is fixed by releasing the next version, never by
rewriting a tag.

## Changing this document

Changes to governance go through a pull request that a maintainer approves, like any other change.
