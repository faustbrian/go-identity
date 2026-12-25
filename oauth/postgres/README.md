# OAuth PostgreSQL

Native RP transaction storage and recoverable PKCE custody, under development.
`NewSigninService` and `NewSigninCompletionService` compose existing-account
OIDC signin; `NewLinkService` composes explicit-self password-session linking.
Both use native authority owners and the existing kernel coordinator, not
application-written domain stores. Publication and complete OAuth qualification
remain unfinished.

## Live social-provider registration authority

Apply `ProviderAuthorityMigrationSource` after the OAuth schema, before
selecting a live reader. `NewProviderAuthority` reads the exact tenant and
provider ID from the shared primary without caching. An absent registration
or unavailable primary supplies no authority. `Version` is the live connection
epoch; `ProfileVersion` selects the separately configured immutable protocol
profile. Disabling advances the epoch without changing that profile.

A trusted operator uses a separate PostgreSQL role through
`NewProviderAuthorityOperator`. Apply an explicit initial enabled version,
then supply the current expected epoch for each subsequent transition.
Each successful transition commits the row, a redacted audit event and an
existing outbox message together. An exact retry of the latest command has
no additional effects; a superseded command cannot restore old state. A
commit error may be ambiguous; inspect current state or retry the exact
command, never issue a replacement to force the old result.

This is the generic authority owner, not an HTTP administration endpoint.
The proxy can opt into it as described below. The operator result does not
acknowledge lifecycle cleanup or provider-side revocation.

### Admit a provider-disable cleanup generation

Apply `ProviderDisableCascadeMigrationSource` after the provider-authority
migration in the same namespace before opting in. Grant the trusted operator
role SELECT and INSERT on the new admission table; callback and current
authority readers need no access to it. The migration creates a new empty
table and indexes, with no rewrite or backfill of existing authority rows.

Use `ApplyDisableCascade(ctx, change, 0)` instead of `Apply` when this provider
disable should admit cleanup. A zero window selects seven days; explicit
whole-second windows range from one hour to thirty days. A successful call
commits the disable, a pending generation with the frozen required consumers,
the audit record and the existing `social_provider.disabled.v1` outbox event.
The event ID is the original command ID. Exact retry, even after re-enable,
returns the original cascade ID and deadline; a disable committed without
admission cannot retroactively acquire one. Pausing callers does not undo an
admitted disable. A pending generation neither proves cleanup nor waives
retention rules at any consumer. No HTTP route is enabled.

### Retire one original after provider disable

Apply the two `ProxyRetirementMigrationSource` entries, in order and in
separate transactions, after the selected production or preview custody
migration. The first entry has a short exclusive schema lock and does not
rewrite rows; the second validates existing rows without blocking ordinary
reads and writes. Enable retirement only after both entries are applied.
Existing callback writers can still use open and settled rows. Disabling the
retirement caller does not restore erased credentials or reverse the migration.

Use `NewProxyRetirementAuthority` with the authoritative audit reader and the
configured provider operator. Keep this reader separate from the restricted
callback role. Call `RetireDisabledProviderOrigin` on the live-authority
production or preview service with one original issuance, flow, and committed
disable. The method authenticates the retained disable before opening local
Work. It does not accept claims about the operator or prior epoch from a
browser. Missing audit or original issuance history denies retirement.

A committed result means the exact local grant was retired or already terminal,
local bearer custody was erased, and one audit and lifecycle effect committed
with it. This does not settle a previously unknown provider exchange, close the
provider's whole cascade, or publish an HTTP route. A later enabled epoch is
not eligible. Retry an ambiguous result only with the same command and inputs.

### Discover affected originals

The same live native services expose `ListDisabledProviderOrigins` for trusted
operators. Reuse the exact retained disable and audit reader. Start with an empty
`AfterFlowID` and a `ScanLimit` of 1–32. The service reads at most that many
local rows plus one lookahead, returning only authenticated original command
and flow IDs. Continue with `NextAfterFlowID` even when no origins matched.
Feed each eligible original to the existing exact retirement call; discovery
does not authorize or perform that mutation, open bearer custody, or call the
provider. A missing continuation ends this traversal, not the cascade: it does
not establish a stable snapshot or exclude a delayed writer.

### Select the local custody writer gate

Roll out independently for the production and preview custody tables:

1. Apply `ProxyCustodyWriteFenceMigrationSource` for that origin. It adds two
   nullable columns without a backfill and creates an empty fence table.
   Existing writers and settled rows remain usable during this step.
2. Give the restricted writer SELECT on its local fence table (no mutation or
   schema ownership) and select `NewProxyStartServiceWithCustodyFence` or
   `NewProxyPreviewServiceWithCustodyFence` for every writer of that table.
   The selected writer projects the registered provider and live epoch from
   its authenticated original. Existing readers and callbacks are unchanged.
3. In a separate migration, apply `ProxyCustodyWriteFenceActivationSource`
   only after these writers are running. The bounded DDL wait lets earlier
   INSERTs finish. The insert-only gate checks new rows at Read Committed
   transaction commit; unselected binaries cannot insert, but existing rows
   can still settle. Do not roll back to an unselected writer after activation.

If a local denied-through epoch is installed, the gate rejects the same or
older epoch in that tenant/provider without releasing credentials or creating
durable custody. Transaction failure may be observed as unavailable, not a
terminal callback result. Legacy row metadata is not backfilled, and neither
the projection nor activation proves that a cleanup generation is sealed.

### Seal an admitted disable before scanning

After activation, construct a `ProxyCustodyFenceOperator` for the exact origin
and tenant. It borrows a read-only provider-primary pool with SELECT on the
admission table, and a separate local pool with SELECT, INSERT and UPDATE on
the local fence table. The local operator does not need custody writes or DDL.
Keep both pools outside the callback role. The operator pins the original
provider operator's actor ID.

Pass the admission's tenant, source command, cascade ID and generation to
`SealAdmittedProviderDisable`. The operator rereads the pending admission;
an audit-only or ordinary unadmitted disable cannot seal. The local gate must
be active on the selected table. An acknowledged result means the local
cutoff covers that admission’s prior epoch, even if the provider has since
been re-enabled. A later seal may already cover it; an older retry never
lowers the cutoff. Retry an unknown commit with the same selector. This
operator neither retires existing rows nor acknowledges cleanup; scanning
and per-origin retirement remain separate.

For an admitted generation, use `NewSealedProxyRetirementAuthority` with the
same seal operator and selector when discovering or retiring its originals.
Each operation verifies that the exact admission still exists and that the
service's own custody database has the matching active gate and cutoff. It
does not require the source audit payload after pruning. Pass the unchanged
disable to both operations and replay a retirement with the original command
ID. This selection does not change the explicit audit-only path for legacy
disables, and traversal exhaustion still does not acknowledge cleanup.

### Resume a sealed local drain

Apply `ProxyRetirementDrainMigrationSource` after installing the selected
custody migrations. Select `NewProductionProxyRetirementDrain` or
`NewPreviewProxyRetirementDrain` with the sealed authority. Use a trusted
maintenance instance whose local role can SELECT, INSERT and UPDATE the
checkpoint table in the same database as its custody; ordinary callback
instances do not need these grants.

Call `Step(ctx, limit)` with a limit of 1–32. A step may store one page and
confirm at most one target. It keeps the exact pending command IDs through
interruptions, including a failure to save progress after retirement commits.
Retry with the same selected generation and deployment; a contested
checkpoint can return a conflict without skipping the target. Stop when
`Exhausted` is true, not merely when a page has no matches. A distinct command
can retire a staged target first. The sealed path advances only if the original
pending command records a definitive no-change result based on authenticated
retired custody and the exact terminal grant. It does not record a second
successful retirement. Unknown outcomes and ordinary failures do not advance
the cursor. `Retired` counts confirmed local targets, not successful commands,
session revocations, or consumer acknowledgements. No HTTP route is added.

### Confirm cleanup for one configured production and preview pair

Apply `ProxyDisablePairMigrationSource` on the provider primary after
`ProviderDisableCascadeMigrationSource` and before opting in. It creates one
empty table and does not backfill old disables. Legacy clients and callbacks
do not read it. Leave the table intact if opting out later.

Build `NewProxyDisablePairOperator` from the configured production Start,
matching preview service, and the existing trusted provider operator. Keep
both custody deployment names and database bindings stable across restarts.
Use its `ApplyDisableCascade` to freeze the pair with the original disable,
audit and outbox. Seal both actual local origins and drive their public drains
with the exact admitted source. Call `Acknowledge` after both are exhausted.
An unpaired, substituted or incomplete admission cannot be acknowledged.
Retry an uncertain acknowledgment with the same selector; a completed repeat
returns the original timestamp without rerunning drain work.

The provider-primary operator needs SELECT, INSERT for the frozen selector,
and UPDATE on `acknowledged_at` only. Its existing shared provider reader
needs no new grants. Actual
custody roles must be able to read their existing gate, cutoff and checkpoint.
The acknowledgement covers only this pair and the `identity/oauth/proxy`
consumer. It neither covers other or historical origins nor completes the
provider cascade, confirms external revocation or raises another event.

Configured providers may explicitly select `oauth.ClientSecretPost` as well as
the existing public or Basic profiles. Original native state binds that choice;
credentials are sent only in the HTTPS token form. This does not add a built-in
provider catalog, automatic credential-channel fallback or Apple hybrid flow.

An explicitly configured `oauth.NewGoogleAccountsProvider` accepts Google's two
documented signed ID-token issuer forms only after full upstream verification.
Native linking and existing-account signin use its canonical
`https://accounts.google.com` issuer and exact subject, so the forms cannot create
separate account namespaces. Raw callback query issuers remain canonical.
`ProviderProfile.GoogleAccounts` is frozen into the existing configuration
fingerprint, encrypted transaction snapshot and canonical state binding. A
same-version policy switch cannot reinterpret an in-flight callback or replay;
retain its original configuration or let the original flow expire. The false
selection preserves released strict profile/fingerprint bytes and the existing
RP verifier AAD schema. No new authority, journal, signup or email merge is added.
Controlled signed-token/native PostgreSQL consumers do not claim live Google
interoperability or complete provider-catalog qualification.

## Production OAuth preview Start and callback

Install `ProxyTransactionMigrationSource` after the base OAuth schema. Select
the identity coordinator's directory, preparation, external-admission and proxy
preparation-erasure histories, and the capability, audit and lifecycle owners.
Configure `NewProxyForwardService` with a production deployment, primary pool,
service actor, policy/authority IDs and retained state and wrapping keys. Pass
the returned service to `oauthproxy.NewProductionCommandCallback` for the same
deployment and exact configured provider and preview targets.

The original transaction must already be durably recorded. Generation can open
its PKCE verifier only after the coordinator acknowledges exclusive reservation
and the generation marker. A provider denial never opens the verifier. The
callback atomically finalizes the original proof, records the known disposition,
erases temporary proof and PKCE custody, and commits `identity.oauth.use_proxy`
with the lifecycle effect. No production user, account or session is created or
updated. A replay cannot disclose a previously committed result. An unknown
outcome returns a redacted reconciliation error and never repeats an uncertain
provider exchange. An exposed callback still needs counted provider-callback
admission at its transport boundary. Selecting the callback alone does not
enable initiation, HTTP or preview session issuance.

`ProxyCallbackRateSource` authenticates the original provider, transaction and
lifetime for that transport's rate budget. Pass the trusted network tenant, not
a tenant from callback parameters. This read does not reserve the original,
release proof or PKCE, or replace the callback's own admission checks.

To enable native initiation, also install the coordinator's
`OAuthProxyStartPreparationErasureMigrationSource` after its forward counterpart.
Construct `NewProxyStartService` with that same forward service and exact OIDC
provider, claims profile, active state key, and production-scoped capability
preparation codec. Select one trusted preview tenant, actor, HTTPS origin and
redirect, recipient, and bearer authenticator. The principal must match the
configured issuer and actor, with the sole configured audience and sole
`identity.oauth.proxy-start` scope.

Call `Start` with the original preview command and transaction, request
fingerprint, and resolved Remember policy. Only the invocation that both
generates the authorization and receives commit acknowledgement can return
`Authorization()` and `Binding()`. Retain that binding in the intended preview
before redirecting the browser. No verifier or grant proof is returned. Exact
committed retries do not reveal another authorization. An unavailable result
does not establish whether the original committed; do not restart with a new
command or transaction to recover its result. This API neither mounts an HTTP
route nor consumes the handoff in a preview session.

Preview databases may separately install `ProxyPreviewBindingMigrationSource`
after their base OAuth history. It only creates an empty expected-binding table
and indexes; it does not select a writer, consumer or route. The preview's
session and capability owners still decide whether a handoff can be used.

Then install `ProxyPreviewClockLeadMigrationSource` (three versions) before
deploying a preview store that admits `identity.MaximumStampLead` between the
production issue time and the preview database's settlement and retirement
times. When the preview uses retirement, install both preview
`ProxyRetirementMigrationSource` stages before the clock lead, or enable
retirement later with `ProxyPreviewLeadRetirementMigrationSource` (three
versions, after the clock lead). It adds the retirement columns and installs
the retirement shape with the lead under the clock-lead check's name, so a
later clock-lead history changes nothing. Do not use the plain preview
`ProxyRetirementMigrationSource` after the clock lead: its first stage fails
loudly with SQLSTATE 42704 and leaves the installed constraints and rows
unchanged.

Select `NewProxyPreviewService` in the preview with its existing native signin
and session owners. Issue an ordinary `identity.oauth.callback` pre-auth flow
for the exact preview origin, completion URL and resolved Remember policy.
Use that flow in authenticated production Start. Before redirecting the browser,
pass the acknowledged original binding and original cookie to preview `Bind`.
An exact Bind retry does not reissue the original grant.

Pass the returned encrypted handoff and original browser cookie to preview
`Complete`. It never calls the provider. The one-use grant, browser, current
linked account, known-empty MFA, policy, opaque session, audit, lifecycle and
proof erasure use the existing coordinator. Only a fresh acknowledged commit
can return a bearer and a synchronizer token; that delivery retains the earliest
original cutoff. This profile is existing-account signin only and does not
mount HTTP routes, perform implicit signup or add account linking.

### Live provider invalidation

Select `NewProxyForwardServiceWithProviderAuthority` on production and
`NewProxyPreviewServiceWithProviderAuthority` on preview. Construct their
readers against the **same authoritative primary and schema**, using a
dedicated read pool distinct from each local transaction pool. The runtime
reader only needs SELECT. The operator uses its separately authorized pool.
Do not point the readers at asynchronously replicated state.

Start binds the current enabled epoch separately from the static provider
profile. Production checks the original epoch again before opening its PKCE
verifier and before releasing a handoff. Preview checks it before accepting
the original binding, during session completion, and before delivering
credentials. An unavailable authority denies new effects or delivery; a newer
epoch never revives an older handoff, even with the same provider profile.
The two constructor modes do not accept each other's originals. Switching
to live validation intentionally rejects in-flight legacy inputs.

These are fresh primary observations, not a distributed lock across the
provider request or the other deployment's commit. A change observed after
an acknowledged local commit can still withhold the result; it does not
assert that no local row was committed. Retained-state invalidation and
lifecycle cleanup are separate from the reader and operator.

### Drain a disabled One Tap provider

`OneTapStartService.DrainDisabledProviderOrigins` retires a disabled provider's
open One Tap originals one bounded page per Step; the caller keeps the cursor.
Retired, already settled and twice-refused originals advance it. A Step that
cannot finish returns `OneTapRetirementHeldError` naming the original, with the
cursor unchanged; check `errors.As` for it first. Its cause is usually transient
but can also be a pre-reservation denial or invalid input, or the caller's own
context error. When the same original is held across retries, the cause is
permanent, not an outage: a retired envelope key, a changed configuration ID or
provider profile, a changed issuance actor, a schema change, or a decrypt
failure in a restricted (FIPS) crypto mode. Before skipping it, confirm the key
provider is healthy: live callbacks or other originals still decrypt, or a fresh
traversal from an empty cursor holds on the same original. Then report it and
skip it by passing its `FlowID` as `AfterFlowID`. A skipped original is retried
by any later traversal that starts from an empty cursor. See
`onetap_origin_retirement.md`.

## Google One Tap browser start

Install `OneTapCallbackGrantMigrationSource` after `MigrationSource`, using
the same native OAuth schema and a new unused migration version. It adds a
table for encrypted callback proof bound to the tenant, original browser
flow and exact One Tap start command without changing existing RP rows.
Install the kernel request-key, preparation/admission and One Tap erasure
histories, the session One Tap pre-auth histories, and the capability, audit
and outbox contributors before selecting `NewOneTapStartService`. There is no
backfill or down SQL; disabling the service leaves schema and history intact.

Select a trusted tenant, HTTPS origin, service actor, Google callback-mode
provider and the audited, counted risk policy. The application supplies
`onetap.NewBrowserStartRequest` with trusted transport origin, network and
device, resolved Remember policy, browser options and the original retry key.
`Start` performs no Google network call. It commits the original pre-auth
flow, one-use callback grant, sealed proof, audit and lifecycle together.

Only a newly committed start from that invocation returns `Browser()`. Use its
reveal-once token for the supplied blank `__Host-identity_flow` cookie and
explicitly project the permitted browser fields without logging them. Retry
unknown results only with the same original key and unchanged input; this
replay is the start's recovery route, and there is no separate recovery call.
While the original attempt still holds its lease the retry reports
`InProgress`. After the lease expires it resumes the original command, and if
that commit is this invocation's, `Browser()` delivers the flow once. A retry
of an already committed start returns the original outcome, not another nonce
or cookie. Link starts recover the same way, from the same session.
This API does not install HTTP or authenticate a One Tap callback.

### Explicit Google button redirect start

Select `NewOneTapRedirectStartService` with the same trusted start configuration,
the exact registered canonical same-origin HTTPS `Issuance.CallbackURL` and a
zero `Issuance.Cookie`. The endpoint must have a non-root literal path. Supply
the distinct `onetap.NewBrowserRedirectStartRequest` to `StartRedirect`; this
service rejects callback `Start`, and the callback start service rejects
`StartRedirect`. The popup `NewOneTapCompletionService` does not accept a redirect
service; redirect completion is separately selected below.

Redirect start uses the existing request-key, counted admission, atomic session,
capability, audit and lifecycle owners without a new table or replay mechanism.
Its profile binds the exact mode and endpoint in a separate digest domain;
changing the endpoint cannot reuse an original keyed request. Existing popup
fingerprints and prepared callback plaintext remain unchanged.

Only its own fresh committed start returns `RedirectBrowser()`, never `Browser()`.
Use the reveal-once opaque token for the supplied blank, host-only, Secure,
HttpOnly, SameSite=None `__Secure-identity_frontchannel` cookie scoped to the
configured callback path. `Projection` is the validator-owned typed GIS launch:
original client, login URI, base64url nonce, canonical flow-ID button state,
allowed parent origin and unchanged issuance/expiry. It is not a complete GIS
object or a renderer. Button state is a locator, not the opaque cookie or
Google's separate `g_csrf_token` proof. Do not invoke One Tap prompt for this
redirect-button profile or log browser output.

The trusted stable device from the admitted request is retained only inside the
encrypted callback grant for future original-cookie-bound completion. It is
not disclosed in browser output or accepted as a redirect callback hint.
Replay and explicit recovery return historical metadata without browser custody;
unknown, failed or expired delivery releases no cookie token or launch. No Google
endpoint is contacted. Start does not enable callback completion, HTTP decoding,
cookie response handling or live browser interoperability.

## Google One Tap callback and session

Select `NewOneTapCompletionService` with the same configured start owner, the
retained versioned flow-cookie keys, the native session issuer and its separate
CSRF key. Install the One Tap callback session history and its existing
directory, account, authorization and MFA authority dependencies before enabling
completion. Keep the optional hosted-domain restriction tied to the selected
policy version. HTTP routing, request-origin resolution and cookie delivery
remain application responsibilities.

Submit the original flow ID and cookie plus Google's credential and matching
double-submit `g_csrf_token` with the trusted transport context. The callback
resolves an existing linked Google account by verified issuer and subject,
never by email. It requires known-empty MFA authority; it cannot sign up, link
an account or fall back to a single factor when MFA is enrolled or unknown.

On a new commit the native callback consumes the original browser flow and
one-use grant, erases its sealed proof and creates one cookie session. Reveal
the original bearer and CSRF token only for the admitted response and before
the returned `DeliveryValidUntil`; do not derive another deadline. A repeated
browser request cannot disclose either token again. For unknown outcomes use
the returned command ID with authorized `RecoverCallback` in the exact original
flow scope. Recovery returns historical receipt metadata, not authentication.

### Explicit Google redirect completion

Select `NewOneTapRedirectCompletionService` with the original redirect start
service and the same completion configuration, including any trusted exact
`HostedDomain` restriction. Submit `OneTapRedirectCallbackRequest` to
`RedirectCallback`; `Callback` remains popup-only, and the redirect constructor
rejects a popup start service. No HTTP route or provider endpoint is installed.

The request carries the original flow ID and opaque frontchannel cookie, Google's
credential/double-submit values, the exact trusted initiating origin and registered
redirect endpoint, and the trusted current peer address. It has no device field.
Origin, endpoint, mode, bounded credential/CSRF shape and independent original
cookie possession are checked before the original grant's sealed stable device
is available to counted native risk. A popup grant must have no retained device;
a redirect grant must retain the exact bounded device from its admitted start.
The redirect intent has a separate HMAC domain and binds the exact endpoint;
popup intent, session effects and cookie bytes remain unchanged.

Signed credential, signed hosted-domain restriction, existing linked account,
current authorization and known-empty MFA admission still use the existing
owners. Session issuance, original browser/grant consumption and proof erasure
remain one atomic commit. Fresh commitment alone delivers session bearer/CSRF;
replay and `RecoverCallback` expose no credentials or refreshed deadline. This
does not add signup/linking, a browser-selected device, a new replay store, HTTP
decoding or live Google/browser interoperability proof.

## Existing-account signin

The original OIDC profile uses query callbacks, S256 PKCE and nonce binding.
An explicitly supplied `oauth.OAuth2UserInfoFacts` provider selects the separate
OAuth2/UserInfo variant: full additional facts are authenticated in existing
encrypted configuration/state, with a distinct registered actual callback URI.
Use `oauth.ParseOAuth2QueryCallback` at that trusted route; do not route it through
the strict OIDC parser or assume HTTP/Reference automatically selects it.
UserInfo observation expiry and original access-token expiry are retained,
never renewed during restore/replay. No provider nonce or ID-token claims are
invented. Existing OIDC JSON and verifier AAD bytes remain unchanged.
Explicit GitHub OAuth-app selection also authenticates its closed token/resource
policy in the same snapshots and callback admission. Before enabling it, apply
both forward phases from `TokenVaultOptionalExpiryMigrationSource` after the
installed vault history, using two unused consecutive versions in its existing
namespace. This preserves old migration bytes/positive rows and adds paired SQL
NULL expiry for ordinary GitHub tokens. Existing OIDC/GitLab writers still require
positive expiry; restore/replay never turns zero into a TTL or fresh evidence.
See the providers module's GitHub profile for rollout and rollback constraints.
The provider's verified issuer and subject must resolve to an already linked
account with its current provider credential. `SignupDisabled` must be true.
There is no implicit signup, email matching, MFA challenge, organization-session
selection, refresh or unlink workflow; enrolled or unknown MFA denies rather
than falling back to single-factor authentication.

Issue the original browser transaction through `session.NewPreAuthIssuer` and
the native `session/postgres.NewPreAuthIssueExecutor`. Its purpose is
`session.PreAuthSessionIssuance`, its action is `identity.oauth.callback`, and
its callback URL is the exact allowlisted application success callback. Bind
the tenant, origin, policy and already resolved `RememberPolicy` there; leave
identifier binding empty. `SigninStartRequest` must carry that exact flow ID,
cookie and Remember policy, not a newly resolved default or a password session.
Its caller is the configured service account acting on that anonymous flow,
not a user chosen before provider verification.

Start and callback require trusted transport `Origin`, `Network` and `Device`.
Device is a bounded browser identity, distinct from the random flow ID and
never a provider claim or request-body override. Callback must retain the
original Device; its Network is trusted attribution for that invocation, not
a provider-selected value. Exact start retries preserve the original network,
device, state, nonce, PKCE and expiry; changed intent conflicts. Current directory
epochs are still checked before delivering a replayed authorization redirect.

Select `risk.PolicyConfig.OAuthProviderDiscovery` explicitly in trusted startup
configuration. Supply the counted, fail-closed audited Authentication evaluator
through `SigninServiceConfig.Risk`; the opt-in omits only the unavailable
identifier dimension for signin-start/callback. Tenant, network and trusted
device counters remain mandatory. `SigninCallbackRateSource` authenticates
original browser/state attribution for an outer provider budget; it does not
reserve state, authorize exchange or replace callback admission.

Install the kernel request-key, preparation/admission, capability, audit,
lifecycle, original-preauth and RP histories before selecting the services.
For an installed session schema, apply both steps from
`session/postgres.OAuthSigninMigrationSource` with permanently allocated
`Version` and later `ValidationVersion`, and the exact installed validated
`PreviousConstraint`. It expands the existing issuance-purpose predicate with
`identity.oauth.callback`, preserving populated rows and original migration
bytes. Expansion uses a bounded exclusive metadata lock without a validation
scan; validation runs separately. Install both steps and retire readers that
cannot admit provider sessions before enabling issuance. Rollback disables
the profile; it does not remove forward history or retained evidence.

`NewSigninCompletionService` takes the native starter and a
`SigninCompletionConfig` with the actual session audience, policy namespace,
issuer and CSRF configuration. `Issuer.Authority` must be nil: provider,
state and browser authentication belong to the native callback owner. It
reserves canonical one-use state before releasing PKCE or exchanging the code,
then retains encrypted, tokenless account/session preparation. Session and
family issuance, original browser consumption, state consumption, exchange-secret
erasure, audit and lifecycle effects share the existing coordinator transaction.
Provider tokens are destroyed rather than persisted as signin credentials.

Only the original newly committed invocation can deliver its session bearer
and CSRF token. A committed callback retry returns the original tokenless
identity/session metadata while the original browser/RP window and current
authority checks permit it; it never discloses another bearer or re-exchanges
the code. A lost or otherwise unknown exchange remains pending: neither retry
nor expiry proves that it failed, and the code is not exchanged again.
Issuer-bound provider denial consumes the original state and erases exchange
ciphertext without exchanging, issuing a session or changing an account; exact
retry returns the original allowlisted error callback.

`SigninCompletionService.RecoverCallback(ctx, query, caller)` observes or
reconciles the original signin command through the existing coordinator.
Use its original command ID, tenant, anonymous flow and service-account actor,
with operation `identity.oauth.callback`; `UserID` and `RecordID` must be empty
and `LinkMode` zero. The caller must match that scope and be authorized by the
configured current `QueryPolicy`. This entry point accepts the signin-completion
profile, not the distinct provider-denial profile. Its `session.IssueResult`
contains only command ID, commit outcome, replay status and retry delay; even
a committed result contains no session, bearer or CSRF token and grants no
current authentication authority. Recovery does not require browser proof or
exchange a code. Live or uncertain exchange remains pending; expired custody
can be reconciled only from the original participants' retained evidence.

Read issued sessions through `session/postgres.NewSessionService` with an
`IdentifierAdmissionConfig` selecting `AuthenticationMethod: "oauth"`,
`CredentialKind: identity.CredentialProvider` and
`CredentialOwner: "identity/oauth"`, plus the same global authority, policy
namespace and audience. The existing primary reader checks the linked provider
credential and exact known-empty factor generation as well as ordinary current
authority; it does not discard the factor dimension. Cookie logout uses the
existing `NewCookieRevokeOneExecutor` with that same profile in its execution
and `SingleFactorSessionAdmissionConfig.Verified` selection, the native reader,
and core cookie sign-out/CSRF services. Revocation remains strictly same-user;
wrong CSRF must not revoke the session.

The direct consumer in
[`reference/social_signin_start_integration_test.go`](../../reference/social_signin_start_integration_test.go)
shows original-preauth issuance, risk configuration, forward migration,
completion, primary read and cookie logout using native owners. It supplies
configuration, not replacement domain stores. This is not automatic selection
by `reference.SocialOAuth`, an HTTP route, or a whole-unit qualification claim.

Construction snapshots configuration but borrows the primary pool, providers,
policy services and clocks; keep them alive and concurrency-safe until calls
finish. The caller owns pool shutdown, provider transport lifetime and bounded
outer contexts. Calls derive their configured timeouts, honor cancellation and
start no worker or background resource. Cancellation after an external attempt
does not establish noncommit. Retain original configuration and state, replay,
PKCE, admission and envelope keys while dependent custody remains recoverable.
Do not log authorization URLs, cookies, parsed callbacks, tokens or secrets;
destroy parsed callback custody after the bounded call on every outcome.

## Explicit account linking

`LinkStart` requires the original fresh password session and synchronizer,
keyed request custody, configured provider/scopes and exact application callback
allowlists. It checks primary directory, credential, policy and known-empty MFA
authority before issuing recoverable state/nonce/S256 custody. Unknown or
enrolled factor state denies rather than selecting a weaker profile.

`Callback` derives its actor from authenticated state and the original browser.
The root journal reserves one-use state before verifier release and exchange;
retained encrypted output resumes without repeating the exchange. Account and
credential changes, encrypted provider tokens and exchange-secret erasure share
the root transaction. Exact committed retry does not require a newly valid
session epoch and never creates a new session. `CallbackRateSource` supplies
only original rate attribution, not exchange or account authority.

Successful linking atomically records `identity.oauth.handle_callback`,
`identity.oauth.link_account` and `identity.account.link` with standard retention
and one correlated causation chain. Known terminal refusals record the same
applicable actions without claiming a mutation. Protected-counter denial erases
the original exchange secrets before exchange; proven rollback can erase them
after final proof expiry without making that proof usable again. Failed cleanup
rolls back terminalization rather than claiming a known refusal.

Backend maintenance can call `EraseExpiredUnused(ctx, maximum, cursor)` to erase
abandoned, expired explicit-link PKCE/state-proof ciphertext even when the browser
never returns. Start with an empty cursor, examine at most 1–100 rows per call,
and continue with its returned cursor until empty. Repeat the sweep later from
the beginning to revisit locked rows. The caller owns scheduling and a bounded
outer context; this service starts no background worker or HTTP route.

Each batch authenticates retained RP metadata and locks its rows before erasure.
Any existing callback command claim excludes that transaction, including pending
or uncertain exchanges; expiry is never evidence that a code was not exchanged.
Claimed rows advance pagination so they do not starve later abandoned rows.
The canonical journal/capability owners remain unchanged. A batch error returns
no count or next cursor; retry from the prior cursor after an unknown commit
acknowledgement. Keep the configured provider and retained keys available until
their custody is drained. This is a maintenance entry point for a trusted backend,
not an end-user operation or a substitute for external-effect reconciliation.

For a known attached callback abandoned beyond the original RP window, use
`RecoverExpiredAttached(ctx, tenant, maximum, cursor)`. It authenticates retained
metadata and enters the existing coordinator's unanimous-negative recovery. No
browser credential, current state proof, grant restoration or second exchange
is needed. Ordinary expired callbacks still deny. Unattached/uncertain exchanges
remain pending; expiry alone never proves noncommit.

This tenant-scoped sweep examines at most 1–100 rows and rejects a cursor from
another tenant. It closes each candidate through its own canonical transaction,
without holding an RP lock ahead of the coordinator's claim-first lock order.
Counts describe acknowledged noncommit observations, not exactly-once erasures;
concurrent sweepers can observe the same outcome. On error, prior counts and
the last completed cursor remain valid. Keep scheduling and pool lifetime with
the trusted backend caller; this operation exposes no HTTP route.

An issuer-bound provider-error response uses the original state and browser too.
It does not synthesize a code or decrypt PKCE. The existing coordinator consumes
the original grant, erases exchange ciphertext and records a denied outcome
with the RP lifecycle transition, then returns the original allowlisted error
callback. Exact retry returns that outcome; replacing the error with a code
cannot exchange or link. Provider text is never surfaced, and cancellation
does not create an identity/session or change the existing password access path.

If denial-secret erasure fails, the transaction retains its pending receipt and
reserved state rather than acknowledging cancellation with secrets left behind.
Retry can finish the original cancellation while its RP window remains valid.
After expiry, `RecoverExpiredAttached` can settle that original claim through
the registered native owner, atomically erasing custody, releasing state and
recording failure; it cannot produce a successful cancellation redirect.

A definitive token-endpoint refusal is authenticated and retained in the same
preparation journal. Retry and historical recovery settle it without another
exchange or a final link grant. A lost response or failure before durable
retention remains uncertain; expiry does not turn that uncertainty into refusal.

Final successful linking uses `PrepareLink` and the neutral `LinkUnitOfWork`:
the ready handoff carries immutable `LinkCommand`/`LinkParticipants`, not an open
transaction. `WithinLink` binds a private authoritative writer, applies the
identity transition and commits every required participant through the existing
coordinator. A provisional `LinkApplication` is not a durable receipt. Handoff
copies share one-use execution and preserve the original earlier deadline.

Install the native kernel account/preparation/erasure and RP/token-vault histories
before selecting the service. The reference backend owns that composition when
`SocialOAuth` is selected; `HTTPSocialOAuth` independently selects routes. Stable
intent custody is separate from retained state, PKCE and envelope rotation keys.
The linking profile does not select signin, refresh or unlinking; native
existing-account signin requires the separate composition described above.

This service also selects the risk owner's `RetainCounterKeyVersions` profile.
Install `risk/postgres.CounterKeyVersionMigrationSource` after protected-counter
history before enabling it. Original charge aliases are retained atomically and
read back through that owner before reconstructing a retry. Retained-key additions
do not replace the original redirect, command, protected network or expiry;
missing original keys or unknown historical metadata deny. New charges continue
to require the full current key set. Request admission time is not new logical
intent, but the original primary time still bounds every authorization and effect.

## Explicit account unlink

Select `NewUnlinkService` with the existing `LinkService` and a real
`password/postgres.AccountUnlinkPrimarySource` on the same native primary
pool. Install the kernel's account-unlink preparation and validation histories
and the password owner's `AccountUnlinkReauthenticationMigrationSource` before
enabling this profile. Its partial index is built in a bounded transaction;
if that step times out, the earlier expansion remains recorded.

Issue a fresh password proof for `identity.account.unlink`. Use the exact
linked account versions and known-empty MFA generation, original session and
cookie synchronizer (for cookie transport), and a new command ID. Retain those
values for an exact retry. The command consumes the password proof, removes
local encrypted provider tokens and invalidates dependent credentials together,
while requiring working independent password access. For an uncertain result,
call `Recover` with the original command, account, tenant and user under current
authorization. Neither operation requests remote provider revocation.

## Owned provider account info

Call `LinkService.ProviderInfo` with the original cookie credential, routed
tenant, exact account ID, and the trusted current self-user policy context for
`identity.account.provider-info`. The method returns a mapped provider subject
and the latest stored token version under current account authority. It uses
the existing linked account and base token vault histories; no separate
refresh, provider call, or secret retrieval is performed. Treat `TokenVersion`
as the version selector for refresh, never as current token usability or
authorization. A missing, foreign, or no-longer-current record denies without
disclosing metadata.

## Stored provider access tokens

Construct `NewProviderAccessTokenService` from the existing `LinkService` and
the deployment's explicit `ProviderAccessTokenRateAdmission`. Install the
link owner's existing vault and prepared-request-key histories. Only the
selected ordinary OAuth2/UserInfo vault and current fresh single-factor
password-session profile are admitted here. The native owner verifies the
original cookie and CSRF, current self-account policy, exact stored grant
scopes and an unexpired original access expiry. No provider request or
refresh is attempted. Stored grants with no usable expiry do not qualify.

Use the same request key after an uncertain result. Once committed, a fresh
authorized same-owner request can obtain the exact original eligible vault
generation, never a successor or a cached response. Admission is charged per
invocation, and historical receipts do not substitute for current authority.
Read the access-only result synchronously through `Use` and call `Destroy` on
every exit. This service does not mount HTTP.

## Stored provider grant refresh

Construct `NewProviderRefreshService` from an existing `LinkService` and the
IDs of the confidential OAuth2/UserInfo providers that may refresh using POST
client authentication. This does not enable HTTP, OIDC refresh, or session
rotation. Apply the protected-counter and
`postgres.OAuthProviderRefreshErasureMigrationSource` histories, both
`TokenVaultOptionalExpiryMigrationSource` phases, and the
`ProviderRefreshReceiptMigrationSource` in the OAuth schema before opting in.

Call `Refresh` from trusted transport with the account ID, expected stored
grant version, current owning password session, cookie CSRF token, origin,
network, and `identity.account.refresh-token` authorization context. The
service selects the configured provider and derives the original command key
from the account and grant version; neither can be overridden by the request.

For the exact configured Discord OAuth2 profile, the original link must have
reported the `identify` grant explicitly. Refresh requires the same reported
scope, bounded positive access expiry and a distinct successor refresh token.
A response without confirmed successor custody is uncertain; it does not
authorize another exchange or establish whether the old token remains valid.

The result contains command and vault versions, access expiry on success, or
`Rejected` when the provider definitively refused the original grant. Refusal
retires local custody; it does not claim remote revocation. For an uncertain
result, retry the same account and original grant version. Retained history
never grants a second provider attempt or renews the original session and
deadline; a current owning session may read an already committed receipt.
Neither successful nor uncertain results expose access or refresh tokens.

## Neutral One Tap first-account signup

Use `NewAssertionOneTapSignupServices` with `OneTapSignupConfig` to construct
an explicitly paired Start and Completion. Its private profile commitment
separates first-account flow custody from existing-linked-account One Tap.
The ordinary assertion-completion constructor rejects this signup Start.

Configure the strict generic provider with `NewOIDCProviderWithClaims` selecting
exact `email` and `email_verified` claims. Both must be present in the original
valid signed assertion, with a nonempty mailbox and boolean verification true.
The original nonce, issuer, subject, audience, tenant, browser cookie, Origin and
double-submit proof remain mandatory. No code exchange or provider driver is
used. The configured address parser owns normalization; email equality never
selects or links an existing account.

Install directory account/credential/identifier-normalization/retirement and
retired-provider-subject history, One Tap session history, and both steps of
`mfa/postgres.OneTapSignupMigrationSource` after every selected narrower MFA
signup suffix before enabling traffic. The new source is forward-only. Leave
the expansion installed when rolling back code; do not install an earlier
narrowing signup CHECK after activation.

Start and complete through the existing One Tap operations. The exact original
callback creates the user, verified mailbox, provider account/credential,
known-empty MFA and authorization generation, then issues its session and
consumes original browser/grant with audit/lifecycle in the same Work. Pending,
occupied or retired mailbox/subject denies; no incumbent signin fallback occurs.
A signed explicitly false email verification settles terminal denial and erases
original grant ciphertext without creating identity or session authority.
Only a fresh committed callback releases bearer/CSRF. Retry/recovery is
credential-free and never creates another identity, factor row or session.

## Storage ownership

`MigrationSource{Schema: "identity_oauth", Version: allocatedVersion}` supplies
one forward migration for the existing migrations runner after the identity
kernel. It preserves populated identity rows and installs no endpoint. Use a
dedicated unoccupied schema and permanently allocate the version in the owning
composition's history. No destructive down migration is provided.

RP rows distinguish authenticated-user linking from actual anonymous pre-auth
flows. State lookup uses keyed digests. PKCE, canonical state proofs and private
bindings are encrypted; SQL constraints do not authenticate their contents.
The canonical capability participant and kernel journal retain all replay,
reservation, execution and recovery authority. This is not another journal.

Private PKCE custody uses the existing secret-envelope AEAD and core OAuth
verifier, exact RP AAD, separately keyed commitments and original deadlines.
The selected native AAD values are limited to 1024 bytes, matching the upstream
envelope context bound; longer values fail rather than being truncated.
Opening custody alone cannot authorize exchange. Actual callback orchestration
must reserve canonical state and admit the original browser/session first.

No flow, account, session, token-vault, HTTP or whole-unit qualification claim
follows from these storage and cryptographic checks.

## Tests

Run `go test ./...` for custody behavior. The integration-tagged storage tests
require an explicitly provisioned disposable loopback PostgreSQL server
through `TEST_DATABASE_URL`, which CI sets from its PostgreSQL service
container. They create and remove a unique child database; never point them at
an existing application database.
