<!--
docs/runbook.md
Outlines operational procedures, troubleshooting steps, and incident response.
-->

# VulnFlow Operational Runbook

## Approval Link SSO / OIDC Authentication

Approval links (`/api/approvals/email-action`) and UI/API approval submissions (`POST /api/approvals/{plan_id}`) enforce human identity verification and approver authorization whenever SSO is configured or `VULNFLOW_ENV=production`.

### 1. Apply Database Migrations (Supabase)

Run all SQL files under `supabase/migrations/` in filename order, including:
- `202611240001_vulnflow_approvals.sql`
- `202611240002_enrichment_cache.sql`
- `202611290001_approval_lifecycle.sql`
- `202612050001_sso_approvers_and_tokens.sql` (adds `public.vulnflow_approvers`, `public.vulnflow_consumed_email_tokens`, and auth provenance columns)

### 2. Configurable Identity Providers

Set `VULNFLOW_APPROVAL_AUTH_MODE=auto` (default):

- **Supabase Auth (Email OTP — zero external OAuth app required)**:
  - `SUPABASE_URL`, `SUPABASE_SECRET_KEY` (and optionally `SUPABASE_ANON_KEY`)
  - `VULNFLOW_SUPABASE_AUTH_PROVIDER=otp`
- **Supabase Auth (Google / GitHub / Azure / Okta / SAML SSO)**:
  - `VULNFLOW_SUPABASE_AUTH_PROVIDER=google` (or `github`, `azure`, `okta`, `sso`)
  - For SAML 2.0 (`sso`): also set `VULNFLOW_AUTH_SSO_DOMAIN` or `VULNFLOW_AUTH_SSO_PROVIDER_ID`
  - Add `${VULNFLOW_UI_BASE_URL}/api/auth/callback` to Supabase Auth **Redirect URLs**
- **Direct Enterprise OIDC (Google OAuth, Okta, Microsoft Entra ID, Keycloak, Auth0)**:
  - `VULNFLOW_APPROVAL_AUTH_MODE=oidc`
  - `VULNFLOW_OIDC_ISSUER`, `VULNFLOW_OIDC_CLIENT_ID`, `VULNFLOW_OIDC_CLIENT_SECRET`
  - Register `${VULNFLOW_UI_BASE_URL}/api/auth/callback` as the OIDC redirect URI

### 3. Approver Authorization

Every authenticated reviewer must be verified and authorized for the target `reviewer_group` via one of:
1. Active row in `public.vulnflow_approvers` (`organization_id`, `email`, `approver_group`)
2. IdP `groups` claim matching `reviewer_group` (`VULNFLOW_OIDC_GROUPS_CLAIM`, default `groups`)
3. `VULNFLOW_APPROVER_ALLOWLIST` or `VULNFLOW_NOTIFY_GROUP_EMAILS`
4. Optional domain enforcement via `VULNFLOW_ALLOWED_APPROVER_DOMAINS`

When an unauthorized user clicks a forwarded approval link, VulnFlow returns HTTP `403`, logs `APPROVAL_AUTH_DENIED`, and leaves the single-use `jti` token unconsumed.
