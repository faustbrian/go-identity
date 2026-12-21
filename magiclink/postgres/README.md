# Native PostgreSQL magic-link composition

This experimental Go 1.27 module composes the existing identity coordinator,
capability issuer, encrypted delivery, risk and session owners. Public signin-only
and explicitly selected signup request, consume and recovery paths are present.
Selected enrolled-MFA login yields an original continuation rather than a
single-factor session; native TOTP completion is composed separately. This is a
backend library, not a login UI or a release-qualified identity product.

## Public request and consumption

`NewRequestService` selects explicit `RequestConfig`, a primary pool and the
local envelope keyring. `Request` binds original browser possession, callback,
address policy and risk; issuance, delivery intent, audit and lifecycle effects
share the existing coordinator transaction. The caller receives a neutral
acknowledgement, not a bearer or selected account. A configured delivery worker
sends only committed encrypted custody through the consumer's bounded sender.

### Optional request CAPTCHA

Use `NewRequestServiceWithCaptcha(pool, config, keys, captcha)` to require
action-bound one-use evidence for `identity.magic-link.request`.
`RequestCaptchaConfig` supplies a versioned configuration ID, the native risk
repository with matching retained original CAPTCHA custody, and verifier-only
`risk.CaptchaEvidenceIssuerConfig`; leave its `Executor` nil. Select the same
`Policy.WithMagicLinkRequestCaptcha()` for the issuer replay policy, counters
and request risk evaluator. Install the existing kernel counter-preparation and
risk CAPTCHA, scope, use and selected counter histories before enabling it.
Use compatible kernel/risk readers for the selected `magic-link-request-captcha`
schema; construction runs no migration or provider callback.

Call `RequestWithCaptcha(ctx, magiclink.CaptchaRequest{Request: request,
CaptchaToken: response})`. The response is borrowed for one bounded call,
copied before use and cleared afterwards. The selected instance rejects ordinary
`Request`; missing, rejected or unavailable challenges never fall back. The
native original generation alone may verify and issue evidence. Its signed,
token-free use checkpoint stays in the existing encrypted preparation, and the
final transaction consumes it together with request, issuance and delivery.
Suppressed recipients consume evidence with the same neutral acknowledgement
without a link or message. No raw provider response enters journal custody.

Exact in-flight retries retain the original command, and committed retries or
`RecoverRequest` retain its acknowledgement without another provider call,
issuance, render or message. Changed opaque input conflicts with the original
request key. `NewRequestService` remains default off with unchanged profile and
request bytes. CAPTCHA protection belongs to requesting a link only; consume
and signin retain their independent policies and original lifetimes.

### Optional request email language

Set `RequestConfig.Delivery.RequestLocales` to accept the transport's
pre-negotiated `RequestRequest.DeliveryLocales`. The configured `Delivery.Locales`
must then contain one to eight unique canonical BCP 47 tags, each at most 35
bytes, and is copied at construction. A request may select any bounded unique
subset/order from that allowlist; an empty selection uses the configured order.
Raw headers, unsupported tags, aliases and noncanonical spellings are rejected
at this native boundary rather than normalized or persisted.

The effective chain is copied before recipient/custody work and used unchanged
in first-generation rendering and the existing keyed intent. The same chain
recovers the original request; a changed effective chain returns the existing
typed `identity.ConflictError` without another issuance or message. The delivery
owner retains the realized encrypted output, so retries do not render or send
again. This adds no preference read, storage, queue or recovery result field.

With `RequestLocales` disabled, only an empty request selection is accepted and
the shipped configuration and intent serialization stay unchanged. The opted-in
display policy is bound inside `request.intent`; credential profiles, consumption
scope and origin-output custody keep their existing meaning. Construct templates
with the delivery owner's `NewTemplateRenderer`; that owner validates the catalog
and resolves the selected chain during rendering.

Select `RequestConfig.Signup` and its matching `Possession` policy to admit
`SignupIfAllowed`. An unused mailbox receives a signed prospective creation;
request/delivery creates no user. Existing verified accounts use the normal
signin path without duplicate creation. Occupied ineligible mailboxes remain
enumeration-safe. Consumption alone creates the user, verified email, empty
factor authority, policy authority and session in the protected transaction.
Install kernel registration/acceptance and magic-link registration extensions,
plus the MFA owner's magic-link signup extension, before enabling this profile.
Reuse the same identifier comparison/retirement key history as other account
creation methods. New prospective resends supersede previous unused links in
the original mailbox/browser/policy family, not by newly allocated account IDs.

After structural and delivery-locale validation, a non-cancelled
`SignupIfAllowed` request returns `magiclink.SignupDisabledError` if signup
has not been selected, before address parsing, account lookup or durable
admission. It retains `identity.InvalidInputError` through
`Unwrap` for existing native callers. This deployment-wide classification says
nothing about whether the mailbox exists; signin-only behavior is unchanged.

For already-issued prospective links after disabling signup, explicitly retain
the original frozen `RequestService` with
`currentConsumer.WithOriginalRequestProfiles(originalRequester)`. The method
returns a new consumer and accepts one to sixteen distinct original profiles;
it does not mutate or accumulate configuration. Retained owners must use the
same primary pool, session configuration, issuer, audience, deployment and policy
namespace, and their resources must outlive consuming calls. The current issuer
must still verify original keys and proof formats. Unknown configurations have
no fallback.

Retained profiles authenticate refusal metadata only. Both consuming entry
points require current callback/origin and result-access policy plus the exact
original browser, committed journal and signed/encrypted prospective scope
before returning `magiclink.SignupDisabledError`. They expose no quota subject
and do not reserve or consume a use, create an account or issue credentials.
Other live retired profiles deny; this selection never restores old signup,
risk or session authority. Authenticated historical expiry may use the retained
original profile without producing a grant.

`NewConsumeService` composes the public explicit-consumption path. It authenticates
the original proof and durable provenance, cookie/origin/callback and current
account/address/factor/policy/risk authority before atomic session issuance.
Inspection does not consume a link. Recovery is credential-free and cannot
redeliver a token. Required but unsupported MFA denies instead of falling back
to a single-factor session.

A restrictive fresh result from the current owning risk evaluator returns
`magiclink.RiskDeniedError`, retaining `identity.ForbiddenError` through `Unwrap`.
The original callback must already be admitted. Missing, stale, unavailable or
invalid risk custody keeps its existing failure; it is not guessed to be a
policy refusal. Retained request profiles never supply current risk admission.

Authenticated expiry is separate historical metadata, never a usable grant.
Both native consuming entry points return `magiclink.ExpiredError` only after
the capability owner's opaque original-expiry reader, current result-access
policy, original browser intent/cookie, full signed request reconstruction and
current recipient binding agree. Prospective signup additionally authenticates
the original encrypted preparation without authorizing mailbox possession or
account creation. Superseded, foreign and mismatched originals stay forbidden.
This read-only path does not reserve, consume, renew or generate credentials.

## Original primary metadata for MFA

After authenticating the original child and stored continuation, use the
capability owner's `ReadMFAMagicLinkParent` to obtain opaque consumed-parent
custody. `RequestService.ReadMFAMagicLinkPrimary` then reads the original committed
request under current history-access policy, decrypts its existing preparation,
reconstructs every signed payload field and matches the complete canonical
digest. It returns the original recipient and `session.MagicLinkAuthentication`,
not a factor proof, current access authority or session credential.

Supply the original restored browser flow and the stored continuation's original
primary authentication time. These are trusted native inputs, not request
overrides. Before charging a factor denial or completing a session, verify the
submitted cookie and use the session owner's consumed-browser guard. Repeat
current recipient/account/factor/policy checks in the protected completion
transaction; historical metadata alone cannot authorize it. No old risk admission
is restored as new permission and no primary bearer is needed again.

## Codec compatibility and adoption

New signin request outputs retain their full command inside an authenticated
`MLR2` origin codec. AAD binds the exact original command scope, generation and
configuration, without needing unrecoverable initiating fields. The existing
journal remains its only persistence owner; no new intent table is installed.
Legacy signin and prospective retry contexts keep their original meaning.
Changing or removing the codec marker cannot relabel ciphertext successfully.

Origin-only reconstruction deliberately refuses legacy signin records lacking
the retained full command. Ordinary retries can still restore those records
with their original input. Upgrade every request writer before enabling MFA
challenge branching, and fail closed on missing origin custody rather than
inventing metadata or asking for another reusable primary credential.

## Security and ownership

Pools, immutable configuration and opaque inputs are borrowed; earlier context
deadlines win over configured finite budgets. No background goroutine or separate
transaction owner is created. Do not log or implicitly serialize metadata,
proofs, cookies, preparation output or reveal-once results. Foreign actors/scopes,
corrupt history and unavailable authority return zero projections. Consumers
supply configuration and bounded policy/provider callbacks, not replacement
domain stores or workflow implementations.

Native public request/delivery/signin, origin reconstruction, legacy restoration
and denial/rollback/retry behavior have focused integration tests. The origin
test's consumed-parent/child tuple is a labeled fixture; its native atomic
production has separate capability-owner tests. Neither proves completed public
MFA login. Complete MFA/reference/HTTP composition and release gates remain.
