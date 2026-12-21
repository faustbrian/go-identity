# Opt-in enterprise OAuth2 grant refresh

This Go-only consumer composes the existing `go-sso/postgres` refresh owner.
It does not add a protocol adapter, token store, named provider driver,
revocation operation, HTTP endpoint or automatic refresh worker.

## Select and obtain the handle

On the existing `EnterpriseOAuth2` configuration, set `GrantRefresh` to true.
No additional endpoint, session policy or credentials belong in this selection:
the graph uses the exact selected native completion service, installed provider
and existing uncached session-validation profile. Construction performs no
database or provider I/O.

Keep the normal `ComposeStores`, migration planning/application, provider/worker
composition, `ComposeFeatures` and `Initialize` sequence. Obtain the handle with
`features.EnterpriseOAuth2GrantRefresh()`. Before selection, after Close, or on an
uncomposed graph it returns unavailable; obtaining the handle does not refresh
anything. Calls through a retained handle require the initialized graph lifetime.

## Invoke the existing operation

Build the request with `sso.NewRefreshEnterpriseToken` using the exact native
restorable grant reference and original idempotency key. Pass that request and
the linked member's current `ssopg.ProviderGrantRefreshBrowser` to the handle's
`Refresh` method. The native owner retains all current cookie, origin, CSRF,
membership, provider-generation and grant-version checks. There is no fallback
to a social provider, OIDC grant, raw token or alternate session authority.

The result remains `ssopg.ProviderGrantRefreshResult`: local command completion,
provider outcome and optional successor reference are distinct. No token bytes
are exposed. After an ambiguous response, retry only the exact original request
and key to recover its native outcome; do not make a new provider attempt. A
historical successor reference does not prove that the successor is current.

## History and disabling

The existing OAuth2 protocol and session history stays unchanged. Selection
appends the native fence and refresh sources in the dedicated
`identity_enterprise_oauth2_grant_refresh` history at versions 1 through 4.
It reuses the existing identity account/preparation history's version 2411 for
terminal refresh erasure. SAML already includes exactly that migration; selecting
both profiles neither duplicates it nor changes the SAML prefix or checksums.

Apply the normal Reference migration plan before initialization or serving
refresh. After installation, set `RetainGrantRefreshHistory` to true when
disabling `GrantRefresh`, retaining the existing OAuth2 login configuration.
Retained history alone exposes no operation. There is no down migration or
automatic adoption of native tables installed outside these Reference histories;
such an installation needs its existing migration identity reconciled first.
An ordinary OAuth2 history ending at 2410 can append 2411 without rewriting its
prefix; an existing SAML history keeps its already-installed 2411 and successors.

## Verification boundary

The offline checks cover construction denial, graph handle selection,
retained-history denial, and native migration identity/order, including SAML
co-selection. The composition-only integration case additionally reuses the
task-owned loopback PostgreSQL and synthetic local issuer fixtures to construct
the actual native owner and compare ordinary, selected and retained-history
graphs. It does not initialize the graph, execute workers, sign up users,
register providers, exchange tokens or invoke refresh. Native runtime refresh
behavior, token custody and provider interoperability are not newly verified.
