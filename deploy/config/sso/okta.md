# Okta (OIDC sign-in + SCIM provisioning)

**Sign-in.** Applications → Create App Integration → OIDC, Web Application.
- Sign-in redirect URI: `https://holdfast.acme.example/api/v1/auth/oidc/callback`
- Assignments: the `holdfast-users` group.
- Sign On → OpenID Connect ID Token → Groups claim type "Filter", name `groups`, "Starts with" `holdfast-` (or `payments-`).

```yaml
auth:
  oidc:
    enabled: true
    display_name: Okta
    issuer: https://acme.okta.com          # or your custom authorization server, e.g. https://acme.okta.com/oauth2/default
    client_id: 0oa1example
    client_secret: ${HOLDFAST_OIDC_CLIENT_SECRET}
    scopes: [openid, email, profile, groups]
    auto_provision: true
    default_org: Acme
identity:
  groups_claim: groups
  required_groups: [holdfast-users]
  role_map: { holdfast-admins: admin, holdfast-approvers: approver }
```

**Provisioning.** On the same app: General → Provisioning: SCIM. SCIM connector base URL
`https://holdfast.acme.example/scim/v2`, unique identifier field `userName`, supported actions: Push New Users,
Push Profile Updates, Push Groups; authentication mode "HTTP Header", the SCIM token from Settings → Identity.
Enable "Deactivate Users": Okta sends `{"op":"replace","value":{"active":false}}`, which signs the person out everywhere.
