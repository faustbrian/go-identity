# Combined OIDC login and consent

The existing selected public OIDC issuer accepts `prompt=login consent` and
`prompt=consent login` on its ordinary `/oauth2/authorize` query. Use matching
public core, OIDC child and native versions. No additional feature flag,
provider driver, route or migration is introduced.

The initial response is the original `fresh_authentication_required` continuation.
Complete genuine password sign-in, then explicitly approve that same request
through `/oauth2/continue` with its current session and synchronizer. An old
authentication is denied with `login_required`; authentication alone does not
approve the request. Original account/client, scope, PKCE, nonce, state and
exclusive continuation deadline remain fixed. Reusing the continuation never
delivers a second code. `none` remains exclusive and account selection is not
approximated by reauthentication.

`TestReferencePostgresManagedPublicOIDCFreshHTTPS` exercises both orderings using
the real selected HTTPS issuer, genuine password sign-in, protected approval,
code/S256 exchange and independently verified ID-token auth_time and UserInfo
subject. The native combined-prompt tests separately prove prior approval
cannot replace explicit consent and denial preserves the prior consent state.
