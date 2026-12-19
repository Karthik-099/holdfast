# Single sign-on: OIDC, SAML bridges, group mapping, SCIM

Holdfast speaks **OpenID Connect** for sign-in and **SCIM 2.0** for provisioning. It does not implement SAML
itself: XML signature verification is a classic source of authentication bypasses, and no maintained SAML
library is vendored. If your IdP only offers SAML, put a small OIDC bridge in front (Keycloak or Dex below).
Okta and Entra ID speak OIDC natively, so no bridge is needed.

All examples use fictional names (`acme.example`). Group mapping lives under `identity:` in the server config:

```yaml
auth:
  oidc:
    enabled: true
    issuer: https://login.acme.example/...
    client_id: holdfast
    client_secret: ${HOLDFAST_OIDC_CLIENT_SECRET}
    scopes: [openid, email, profile, groups]   # "groups" only where the IdP needs a scope for it (Okta, Dex)
    auto_provision: true
    default_org: Acme
    default_role: viewer
identity:
  groups_claim: groups
  required_groups: [holdfast-users]
  role_map: { holdfast-admins: admin, holdfast-approvers: approver, holdfast-operators: operator }
  team_map: { payments-ai: "payments:operator", payments-ai-leads: "payments:approver" }
```

Roles and IdP team memberships are re-evaluated at **every sign-in**, so removing someone from a group demotes
them the next time they sign in. With SCIM it happens at once, and `active=false` deletes their sessions and tokens.
Settings → Identity has a preview: type a set of groups and see the role and teams they would get.

| IdP | Protocol | Files |
|---|---|---|
| Okta | OIDC + SCIM | [okta.md](okta.md) |
| Microsoft Entra ID | OIDC + SCIM | [entra.md](entra.md) |
| Any SAML IdP (ADFS, PingFederate, Google Workspace SAML, JumpCloud, ...) | SAML → Keycloak → OIDC | [keycloak-saml-bridge.md](keycloak-saml-bridge.md) |
| Any SAML IdP, lightweight | SAML → Dex → OIDC | [dex-saml-bridge.yaml](dex-saml-bridge.yaml) |

## SCIM

1. Settings → Identity → **Create SCIM token** (a service account `scim` with a token carrying only the `scim` scope).
2. In the IdP: SCIM base URL `https://holdfast.acme.example/scim/v2`, authentication "HTTP header / Bearer token",
   paste the token. Supported: Users (create, update, PUT, PATCH, deactivate, delete) and Groups (push, rename,
   add/remove members, delete); filters `userName eq`, `externalId eq`, `displayName eq`.
3. Pushed groups drive `role_map` and `team_map` exactly like OIDC group claims.

## CI without stored secrets

GitHub Actions and GitLab CI jobs can exchange their OIDC ID token for a token valid at most one hour:

```yaml
# .github/workflows/gate.yml
permissions: { id-token: write, contents: read }
steps:
  - run: eval "$(holdfast login --ci --audience holdfast)" && holdfast gate --agent payments-bot
    env: { HOLDFAST_URL: https://holdfast.acme.example }
```

The trust rule (`identity.ci_trust`) must pin the repository or project; the server refuses rules that would let any
repository on the same CI provider mint tokens.
