# Generic enterprise OAuth2 with client-secret Basic

This opt-in profile uses a configured HTTPS identity endpoint, not an OIDC
ID token or a named provider driver. It retains the existing linked-member-only
SSO/session policy and the RFC 9207 issuer-bound shared callback.

1. Register the disabled provider through `ProviderService.ProviderRegisterOauth`
   with `ProviderRegisterOauthRequest.ClientAuthentication` set to
   `sso.OAuthClientSecretBasic`. The method is stored with its exact provider
   version; omitting it keeps the historical Post profile.
2. Install and enable its credential through the existing native administration
   and verified-domain owners. No secret belongs in registration metadata.
3. Configure `EnterpriseOAuth2Configuration.Exchange.Profile.ClientAuthentication`
   as `oauth.ClientSecretBasic`, together with the exact installed provider,
   version, endpoint, client, scopes, subject mapping and redirect. Select
   `HTTPEnterpriseOAuth2Configuration` only to expose the browser routes.
4. Use the existing pre-auth/start/callback/session flow. The token exchange uses
   a single RFC 6749 section 2.3.1 form-escaped Basic header; neither credential
   is repeated in its form or URL. Refused exchange does not retry with Post.

An authentication method that differs from the installation is rejected before
exchange. Changing the transport option cannot change an installed provider's
method; generic provider updates retain the original installation selection.
The standalone adapter remains `sso/oauth2`, with the same original state/PKCE,
credential-generation, synchronous custody and reconciliation contracts.

Run the selected real PostgreSQL/HTTPS consumer with the repository's disposable
fixture and `go test -tags=integration -run '^TestReferencePostgresEnterpriseOAuth2BasicJourney$'`.
No live-provider interoperability or token refresh/revocation profile is implied.
