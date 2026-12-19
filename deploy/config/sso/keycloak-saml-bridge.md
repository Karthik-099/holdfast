# Keycloak as a SAML → OIDC bridge

For IdPs that only speak SAML (ADFS, PingFederate, Shibboleth, JumpCloud SAML, ...). Keycloak validates the SAML
assertion (signature, audience, conditions) and issues an OIDC ID token that Holdfast verifies.

1. Realm `holdfast` → Identity providers → **SAML v2.0**: import the IdP metadata URL. Enable
   "Want AuthnRequests signed", "Validate signatures", "Want assertions signed". NameID: email.
2. Mappers on that IdP: "Attribute Importer" `email` → `email`; "Advanced attribute to group" or
   "Attribute Importer" for the group attribute (e.g. `http://schemas.xmlsoap.org/claims/Group`) → user attribute `groups`.
3. Clients → Create `holdfast` (OpenID Connect, confidential). Valid redirect URI
   `https://holdfast.acme.example/api/v1/auth/oidc/callback`. Client scopes → dedicated → mapper "User Attribute"
   `groups` (multivalued, add to ID token) or "Group Membership" (full path off) named `groups`.
4. Authentication → Browser flow: set the SAML IdP as the default ("Identity Provider Redirector") so users never see Keycloak's form.

```yaml
auth:
  oidc:
    enabled: true
    display_name: Acme SSO
    issuer: https://sso.acme.example/realms/holdfast
    client_id: holdfast
    client_secret: ${HOLDFAST_OIDC_CLIENT_SECRET}
    auto_provision: true
    default_org: Acme
identity:
  groups_claim: groups
  role_map: { holdfast-admins: admin, holdfast-approvers: approver }
```

Run Keycloak with TLS and keep it patched: it is now part of your sign-in trust chain.
