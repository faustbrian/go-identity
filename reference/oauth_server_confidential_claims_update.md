# Confidential email client updates

Select `ComposeStoresWithOAuthServerConfidentialEmailClientUpdates` instead of
the ordinary email composition when the issuer needs the client-update HTTPS
operation. Supply the existing `OAuthOIDCClientCreateConfiguration` shared
administrative quota configuration; leave it unset when another selected
administrative feature already owns that quota.

The protocol policy must select `ConfidentialOIDC`, `ConfidentialOIDCUpdates`
and `ConfidentialOIDCClaimsUpdates`, with `ConfidentialOIDCScopes` and
`OIDCScopes` both exactly `openid` and `email`. Keep the existing confidential
email issuer, HTTPS, password sign-in and shared rate configurations. Apply the
existing native client-update migration and shared atomic rate history first.

The selected operation is `POST /v1/oauth-server/client-update`. Send the
original password-session cookie, synchronizer, origin, stable request key and
the exact current client/version. Supply complete redirects, post-logout
redirects and scopes, retaining `openid` and remaining within the configured
ceiling. The native owner checks current management permission; the session
does not identify the client owner by itself.

Changing metadata invalidates old consent and grants. Obtain fresh explicit
consent and use S256 PKCE and the original Basic credential for the updated
client. A retry of the original request returns historical metadata only; it
cannot reveal a secret or authorize the old grants. The selection mounts no
creation or deletion routes and does not change ordinary email composition.
