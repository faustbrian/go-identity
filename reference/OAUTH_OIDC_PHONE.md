# Confidential OIDC phone UserInfo

Select `ComposeStoresWithOAuthConfidentialOIDCPhone(config, dependencies)` instead
of ordinary `ComposeStores`. Configure the existing `OAuthConfidentialOIDC`
issuer with `NewOIDCScopeCatalog([]string{"openid", "phone"})` and set
`ManagedClients.ConfidentialOIDCScopes` to that catalog's scopes. HTTP is still
independently selected by `HTTPOAuthConfidentialOIDC`; no client-management
routes, public clients, pairwise subjects or metadata updates are enabled.

Install the existing confidential issuer, signing and bearer UserInfo migrations
before enabling the composition. No new schema or data backfill is required.
Phone enrollment is a separate opt-in: select the existing phone/OTP owners and
their migrations, configure delivery, and complete native phone verification.
An application-supplied phone string or a pending challenge is not verification.

Register a managed Basic client with `openid phone`. Complete the ordinary
code/S256 authorization and explicitly approve both scopes. Validate discovery,
the signed ID token's issuer, audience, expiry and nonce with an independent RP.
Call `/oauth2/userinfo` with the access bearer and compare `sub` with the verified
ID token. Only this consented read may include `phone_number` and Boolean
`phone_number_verified:true`. Missing, pending or revoked phone custody omits
both fields. The number is not a stable identity identifier. ID tokens never
gain phone claims.

Refresh with `scope=openid` to narrow the grant: UserInfo then contains only
`sub`. Revocation denies the bearer rather than returning claims. Identifier
authority changes invalidate older grants; obtain a new genuine sign-in and
authorization rather than treating a changed phone as authority for the old grant.

`TestReferencePostgresManagedConfidentialOIDCPhoneHTTPS` exercises actual
PostgreSQL, HTTPS phone/OTP verification, independent RP verification, matching
UserInfo subject, scope narrowing and revoked-bearer denial. This is one selected
M31 profile, not full OIDC conformance or provider integration qualification.
