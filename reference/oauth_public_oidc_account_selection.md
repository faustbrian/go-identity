# Managed public OIDC account selection

Select `ComposeStoresWithOAuthPublicOIDCAccountSelection` with the existing
`Session.AccountSets`/history and the default-subject managed public issuer.
The browser argument independently selects existing fresh/silent options.
Native-only composition keeps OAuth HTTP routes absent. Browser selection
also requires the existing account-set bootstrap and enrollment configuration.

The selected GET returns `account_selection_required` and the original opaque
continuation. POST uses original A's ordinary cookie/CSRF plus exact container,
target slot/session locator, actual target slot cookie and independent target
CSRF. There is no UI, user-ID/receipt authority, caller idempotency key or new
route. The native account owner must commit the real choice; the original OAuth
Work rechecks current A/B custody before one pending grant can adopt B and issue
one code. Original client/redirect/state/nonce/S256/scopes/deadlines remain bound.

Selection does not reauthenticate B or mint a member credential. The native
container selects B, while the ordinary cookie remains A's unchanged credential.
Ambiguous source results retain original continuation custody for the same
server-key retry; ambiguous OAuth results never disclose or redeliver code.
Pairwise selection, selected `max_age` and other selection prompt combinations
explicitly deny and remain W2 product work, not qualification-only gates.

`TestReferencePostgresManagedPublicOIDCAccountSelectionHTTPS` uses the actual
PostgreSQL/HTTPS graph, genuine second-user signup and HTTP enrollment. It
retains an ordinary A consent control, denies missing target slot/wrong target
CSRF/replay, and uses the existing independent discovery/JWKS/S256/ID-token/
UserInfo/refresh/revoke consumer to prove distinct selected B and original
authentication time. Native-only composition and existing HTTP defaults remain
separate. No provider, performance, W3 or full-unit release claim is made.
