# Microsoft Entra ID (OIDC sign-in + SCIM provisioning)

**Sign-in.** App registrations → New registration, single tenant.
- Redirect URI (Web): `https://holdfast.acme.example/api/v1/auth/oidc/callback`
- Certificates & secrets → client secret.
- Token configuration → Add groups claim → "Security groups", ID token, emit as **sAMAccountName** (cloud-only
  groups: use app roles instead and set `groups_claim: roles`). Entra emits object ids by default; map those ids.
- Users in more than 200 groups get an overage claim instead of `groups`; assign only the relevant groups to the app.

```yaml
auth:
  oidc:
    enabled: true
    display_name: Microsoft
    issuer: https://login.microsoftonline.com/<tenant-id>/v2.0   # pin the tenant; never "common"
    client_id: 11111111-2222-3333-4444-555555555555
    client_secret: ${HOLDFAST_OIDC_CLIENT_SECRET}
    require_verified_email: false   # Entra omits email_verified; safe only with the tenant pinned above
    auto_provision: true
    default_org: Acme
identity:
  groups_claim: groups              # or "roles" for app roles
  role_map:
    "Holdfast Admins": admin
    "Holdfast Approvers": approver
```

**Provisioning.** Enterprise applications → (the app) → Provisioning → Automatic.
Tenant URL `https://holdfast.acme.example/scim/v2`, secret token: the SCIM token from Settings → Identity.
Mappings: `userPrincipalName` → `userName`, `Switch([IsSoftDeleted], , "False", "True", "True", "False")` → `active`.
Entra adds and removes group members with `PATCH members` / `members[value eq "..."]`; both are supported.
