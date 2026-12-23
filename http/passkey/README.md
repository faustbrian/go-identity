# Optional passkey HTTP

This nested module contributes only explicitly selected cookie-only passkey
operations. The base HTTP module imports neither this package nor a
PostgreSQL adapter. Omitting the feature exposes no passkey routes or metadata.

## Native passkey plus independent TOTP

Set `SigninConfig.MFAContinuation` only when the borrowed native signin owner
supports the original passkey/TOTP profile. Options and assertion requests keep
their existing identified/discoverable input, original flow/device cookies and
exact Origin. After genuine assertion, an enrolled account returns
`signedIn:false`, `challengeRequired:true`, original challenge ID/method/expiry
and a reveal-once child in `X-MFA-Token`. There is no session cookie or CSRF
synchronizer. Retain the original browser cookie and pass this child to the
separately selected native TOTP completion; this module verifies no factor.

With the option absent no child is exported. Replay, ambiguity, cancellation,
invalid native observations and post-middleware expiry disclose no child or
session. Native current-factor policy remains decisive; a failed MFA operation
never falls back to another login method. This is HTTP backend support, not UI.

## Password-free additional-key enrollment

Select `FeatureConfig.SessionEnrollment` with `SessionEnrollmentConfig`, borrowing
the actual native enrollment owner, current session reader, retained synchronizer
keys and shared options/verification limiters. It is mutually exclusive with
password-proof `Registration`. No password verifier or browser-device cookie is
required, and no phase issues or renews a session.

All three requests require the current secure session cookie, exact trusted
Origin and original `X-CSRF-Token`. Keep the optional `label` unchanged:

1. POST `/v1/passkey/register-options` with an original `Idempotency-Key` and
   `{"mode":"session","phase":"assertion","label":"Additional key"}`.
   Deserialize the fresh `options.publicKey` and obtain a genuine UV assertion.
2. POST the same route with a **different** original header key,
   `mode:"session"`, `phase:"registration"`, the same `label`, the first response's
   `commandID` as `ceremonyID`, and the raw assertion as `response`. Deserialize
   the fresh creation options and perform resident-key registration. Delivery
   remains bounded by the genuine original assertion expiry even when these
   registration options have a later protocol expiry.
3. POST `/v1/passkey/register-verify` with `mode:"session"`, the same `label`, an
   original canonical completion `commandID`, the second response's `commandID`
   as `ceremonyID`, and the raw registration `response`. This phase forbids
   `phase` and `Idempotency-Key`. Retain that exact command and body for recovery;
   never allocate a new completion command after an unknown outcome.

Options use canonical `rate.auth`; completion uses `rate.verify` with the native
owner's authenticated original user/challenge, not browser-selected buckets.
Fresh completion returns `registered`, original durability and optionally safe
credential metadata. Retries expose original durability without another
challenge or credential projection. Original cookie/CSRF/self policy and native
protocol/current-authority checks remain mandatory on every retry. No proof ID,
identity/RP/remember override, private proof store or alternate endpoint exists.

`Signup` may share this canonical pair only with identical ingress, Origin,
session-cookie policy and actual shared rate-owner pointers. Its existing explicit
`mode:"signup"` flow/device profile remains separate from `mode:"session"`;
unsupported modes and failed branches never fall back. Session-only selection
advertises no signup, proof or device prerequisite.

## Password-free session-bound rename

Select `FeatureConfig.SessionUpdate` with a `SessionUpdateConfig` borrowing the
actual native `UpdateOptions`/`Update` owner, current session reader, retained
session CSRF keys and shared keyed-secret limiter. This is an alternative to
the password-proof `Update` profile; selecting both fails construction.
Neither profile enables the other or falls back after denial.

POST `/v1/passkey/update` with the current secure session cookie, exact trusted
Origin, stored `X-CSRF-Token` and an original `Idempotency-Key`:

```json
{"phase":"options","referenceID":"<inventory reference>","expectedVersion":1,"name":"Personal key"}
```

The fresh response contains `commandID` and browser `options.publicKey`, including
required UV and the allowed credential. Deserialize base64url fields and obtain
the genuine browser assertion. Send the same intent with `phase:"complete"`,
`ceremonyID` equal to that returned `commandID`, and `response` containing the
WebAuthn assertion. Use a **different** original completion header key. Both
phases use the same protected `identity.passkey.update` action and `rate.secret`.
The native owner binds the original session, reference/version/name, RP, Origin
and trusted client network; changing that intent is denied. Neither `proofID`
nor a caller command, user, tenant, RP or credential override is accepted.

Fresh completion returns safe credential metadata. Matching retries return the
original command outcome only, never another challenge, session or synchronizer.
Unknown commitment stays unknown. No browser device cookie, password verifier,
private proof store, UI or session timestamp is substituted for genuine UV.
Existing password-proof callers retain their unchanged selected contract.

## Password-free session-bound removal and recovery

Select `FeatureConfig.SessionDeletion` with `SessionDeletionConfig`, borrowing
the actual native `DeleteOptions`/`Delete`/`RecoverDelete` owner, its current
session reader and synchronizer keys, and the shared keyed-secret limiter.
It is mutually exclusive with password-proof `Delete`; neither is a fallback.
No password proof reader, device cookie or concrete store is imported.

Every phase is POST `/v1/passkey/delete` with the current secure session cookie,
exact trusted Origin, original `X-CSRF-Token` and one `Idempotency-Key` header.
First request genuine identified UV options for the exact inventory target:

```json
{"phase":"options","referenceID":"<inventory reference>","expectedVersion":7}
```

When that reference is the caller's own already removed key, the response is
`200 {"alreadyDeleted":true}` with no command, options or cookie change. It is
reported after the session, CSRF, Origin and native authorization checks, but
before the native passkey-authority admission; an unowned or unknown reference
keeps the generic denial. Because the check precedes key admission, a same-key
options retry for a target that is now revoked also returns
`{"alreadyDeleted":true}`, not the original command metadata.

Fresh success alone returns browser `options.publicKey` and its original
`commandID`. Obtain a genuine UV assertion and complete with a **different**
original header key, repeating the unchanged target and inventory metadata
version:

```json
{"phase":"complete","referenceID":"<inventory reference>","expectedVersion":7,"ceremonyID":"<options commandID>","response":{"id":"<browser assertion>"}}
```

`response` is the complete genuine browser assertion object, not the abbreviated
placeholder above. Native ownership binds the original session, RP, target,
metadata version, Origin and trusted network; it consumes the assertion with
current self policy, independent surviving-passkey recovery and exact atomic
removal/session effects. The inventory metadata version is not the independent
kernel reference lifecycle version. Completion returns durability only; no
credential payload is required or disclosed, even for fresh removal.

Removal may invalidate the invocation's own session. That invocation may
acknowledge its result only within its original positive-read/context ceiling;
later requests reauthenticate current authority and reject the old session.
After removal, sign in with a surviving key, then recover the original mutation:

```json
{"phase":"recover","referenceID":"<original inventory reference>","expectedVersion":7,"commandID":"<original completion commandID>"}
```

Recovery requires that new current session's cookie and synchronizer. Its header
key is used only for `rate.secret` admission: recovery never allocates, repeats
or rebinds a native command, consumes another assertion or recovers options
history. Retain the original command, target and metadata version. Unknown,
in-progress and not-committed remain distinct; none authorizes automatic retry
or a replacement removal. All phases reject body keys, proof IDs, identities,
RP/session/network overrides and unselected fields. Options expiry and original
positive-read validity are checked again after hooks, with no renewed lease.
No phase issues cookies, synchronizers or replacement credentials.

`FeatureConfig.Signup` explicitly selects the `mode: "signup"` registration
variant. Options accepts only `mode` and original `flowID`, with one header-only
`Idempotency-Key`; completion adds original `commandID`, `ceremonyID`, raw
WebAuthn `response` and optional `label`, and forbids that header. Original
`__Host-identity_flow` and signed device cookies plus exact Origin are required.
Session cookies, session CSRF, proof IDs, email/password and remember overrides
are rejected. Native `SignupService` owns account creation and actual session
issuance, not this transport. Obtain the original flow from that owner or a
selected `http/session` pre-auth method; do not fabricate authority.

When `Registration` is also selected, the same two routes dispatch disjoint
closed schemas: signup requires its explicit mode; enrollment retains its
original proof-ID/session/synchronizer shape without a mode. Both configurations
must use identical ingress limits/host/proxy lists, Origin, session cookie and
shared rate-owner pointers. No failed branch falls back to another method.
Fresh signup alone returns `registered`, `signedIn`, committed command/session
metadata, the owned secure session cookie and synchronizer. Historical and
unknown outcomes return no credential. Selection is off by default and does
not enable conditional UI, other methods or a standalone deployment graph.

Construct `NewFeature(FeatureConfig{Registration: registration, Signin: signin,
Inventory: inventory, Update: update, Delete: deletion})`, where each pointer is optional and at least one is
selected. Pass the returned contribution to `identityhttp.FeatureServices` and
the existing `NewRouter`. `NewFeatureWithMiddleware` uses the same owner stages;
standalone handler constructors are also available. Construction performs no
native IO. Borrowed services, rate owners and clocks must support concurrent
requests and outlive the handlers.

| Path | Body/query | Idempotency-Key |
| --- | --- | --- |
| POST `/v1/passkey/register-options` | Password profile: `proofID`; session profile: `mode:"session"`, `phase:"assertion"` or `"registration"`, optional original `label`, latter adds original `ceremonyID`/assertion `response`; signup: `mode:"signup"`, `flowID` | Required |
| POST `/v1/passkey/register-verify` | Same selected registration mode/intent plus `commandID`, `ceremonyID`, registration `response`, optional `label`; no session-profile `phase` | Forbidden |
| POST `/v1/passkey/signin-options` | `mode`, `flowID`, identified `identifier` | Required |
| POST `/v1/passkey/signin-verify` | Same original mode/flow/identifier plus `commandID`, `ceremonyID`, `response` | Forbidden |
| GET `/v1/passkey/list` | Optional `after`, `limit` (1..100, default100) | Forbidden |
| POST `/v1/passkey/update` | `proofID`, `referenceID`, `expectedVersion`, `name` | Required |
| POST `/v1/passkey/delete` | Password profile: `proofID`, `referenceID`, `expectedVersion`; session profile: `phase:"options"`, `"complete"` or `"recover"`, exact `referenceID`/metadata `expectedVersion`; complete adds original `ceremonyID` and assertion `response`, recover adds original `commandID` | Required in every phase |

## Composition and custody

`FeatureConfig.RegistrationAttestation` is trusted response-schema metadata
copied from the borrowed native services' frozen `Protocol.Attestation`, shared
by all selected registration groups. Zero retains exact `attestation:"none"`;
`webauthn.PackedSelfAttestation` documents exact `attestation:"direct"`. Unknown
policies, or selected metadata without a registration group, deny construction.
It is not a request option and does not change native verification policy. The
Reference graph projects its existing native selection automatically.

`RegistrationConfig` borrows the real session reader, committed signed proof
lookup and native enrollment/source owner. Supply the original secure session
cookie, retained version-distinct synchronizer keys, signed device profile,
exact HTTPS Origin, trusted authorization revision, **session** audience, shared
options/verification rate owners and bounded clock. Each phase needs a distinct
genuine password action proof for its exact native action; a body proof locator
is not a proof. Native owns proof audience, signature, original expiry and use.
The original stored synchronizer must match `X-CSRF-Token`; no token-age lease
replaces session validity. A consumed or expired enrollment proof cannot cause
an options retry to regenerate a challenge.

`SigninConfig` borrows the native identified/discoverable workflow and original
rate-source methods. Supply the real original-flow cookie policy named
`__Host-identity_flow`, matching signed device profile, session cookie, exact
Origin, shared rate owners, fixed trusted actor/revision/session audience, and
the same concrete `email.AddressParser` as the original identity owner.
Local-part comparison and nontransitional IDNA domain processing remain separate.
`SigninConfig.DiscoverableOnly:true` additionally requires `Discoverable:true`
and selects identifier-free signin exclusively. Leave `Address` unset in that
profile: neither handler nor its OpenAPI request accepts identified mode or an
identifier field. Original flow/device/origin, native discovery policy, UV,
rates and one-use completion remain required. The default combined profile
still requires the configured email parser; there is no failure fallback.

`SigninConfig.Conditional:true` explicitly selects conditional presentation for
discoverable options. It requires `Discoverable:true` and the same borrowed
`Service` must implement `ConditionalSigninService`; old implementations gain
no new requirement when this flag is false. Keep the request's existing
`mode:"discoverable"`: fresh options add `mediation:"conditional"` beside
`publicKey`, not inside it. Identified options and discoverable completion are
unchanged. Original keys, commands, flow/device/origin, remember choice, UV,
risk and server expiry retain their native owner. Retries disclose no options.
Applications check browser support and deserialize `publicKey` before calling
`navigator.credentials.get()`; this backend does not implement browser UI or
prove which mediation the browser actually used. No separate ceremony mode,
fallback or longer expiry is introduced.

There is no account lookup in normalization. `Discoverable:true` explicitly
permits `mode:"discoverable"`; no identifier or fabricated user accompanies it.
Omitting that selection denies discovery, never falling back from identified
signin. Initiate the native passkey flow separately; its original remember
choice, target, mode, browser custody and validity remain authoritative.

`InventoryConfig` borrows the real cookie session reader, native safe inventory
and shared safe rate owner. Listing never accepts a user/tenant target. It
projects only native reference ID/version/state/label/AAGUID/backup flags and
timestamps, with a bounded keyset cursor. RP credential IDs, public keys, user
handles, counters and proofs are absent. Native read-risk policy remains separate
from shared HTTP safe admission.

`UpdateConfig` independently selects display-label rename under a genuine
password-authenticated session, its original synchronizer and a signed
`identity.passkey.update` proof. Supply the native management owner's actual
session/proof readers, shared `KeyedSecretRateLimiter`, retained CSRF keys,
session audience, exact HTTPS Origin and trusted revision/clock. No device
ceremony or browser-supplied command, user, tenant or RP is accepted. ReferenceID
is the safe inventory reference, not raw WebAuthn credential bytes; the positive
expected metadata version and exact non-whitespace/control-free UTF-8 name
(at most128bytes) belong in the closed JSON body. The sole retry key comes from
one `Idempotency-Key` header. Native owns signature, freshness, current authority,
one-time proof use and the protected transaction. Install its forward metadata
and password proof migrations before enabling management.

Fresh acknowledged update returns original command metadata, `replayed:false`
and one safe `credential` projection. Matching original-key retries return
`replayed:true` and no `credential`, including after proof consumption/expiry;
they still need the original current authorized session. Protocol keys, counters
and authentication authority are not changed. Unknown/error outcomes disclose
only validated original durability metadata, never replacement authentication.
HTTP shared secret quotas do not replace native mutation-risk admission.

`DeleteConfig` independently selects self-removal under the native deletion
owner's actual password session reader and original signed
`identity.passkey.delete` proof. It uses the same retained synchronizer, exact
Origin, session audience and shared keyed secret-rate owner as update, without
a device ceremony. The body contains only proof/reference locators and the
positive observed metadata version; exactly one header carries the original
retry key. Consumers supply the actual native deletion owner with its configured
reset-backed recovery source, not a boolean recovery assertion or another store.

Both fresh deletion and matching historical retry return only `commandID`,
`commitOutcome:"committed"` and `replayed`. Native atomically owns protocol key
invalidation, mapping/reference removal, passkey authority and session effects.
No authenticator-local erasure is claimed. HTTP does not clear or renew the
original password session: it remains usable for authorized metadata-only
retries. Unknown outcomes do not establish rollback and disclose only validated
original durability metadata. No removed credential projection is returned.

A fresh key for the caller's own already removed reference returns
`200 {"alreadyDeleted":true}` when the native owner reports
`passkey.ErrAlreadyDeleted`, with no command or cookie change. The matching
original key still returns its committed metadata, and an unowned or unknown
reference keeps the generic denial.

## Rates, responses and retries

Options admit the shared IP budget before device/proof crypto; identified
options additionally debit the exact canonical identifier. Completion admits
IP first, then authenticates native original-ceremony metadata, then debits its
original five-minute challenge and user, identifier or anonymous-flow dimension.
This metadata is not an execution lease: historical consumed metadata can be
readable, while native completion independently revalidates and consumes once.
No metadata read renews expiry or establishes account eligibility.

Fresh options return `commandID`, `commitOutcome:"committed"`, `replayed:false`
and `options`, containing the **exact** native `TransferJSON` document with its
`publicKey` wrapper. Save that original command/ceremony ID for completion.
Registration `pubKeyCredParams` describes the native supported passkey profile:
ES256 (`-7`), EdDSA (`-8`, Ed25519 only), explicitly selected RS256 (`-257`), or
an ordered unique combination of these. Set `FeatureConfig.RegistrationAlgorithms`
to the native `Protocol.Algorithms` so the response schema advertises exactly
that selection: nil documents only ES256, and an explicit list permits exactly
its algorithms and parameter count. It does not select an
algorithm, reorder the native list or authorize an unselected key. Native
configuration and verification remain authoritative, and the native default
remains ES256. Other algorithms are not part of this passkey profile.
A matching options retry returns only the original command metadata and
`replayed:true`, with no `options`. Changed key scope/input denies. Never use
a new key to recover an ambiguous original admission.

Enrollment success returns `registered:true` and committed command metadata,
not authentication. Fresh committed signin or explicitly selected signup returns `signedIn:true`,
command/session metadata and the owned secure HttpOnly session cookie plus
`X-CSRF-Token`. Tokens are absent from JSON and never redelivered on replay.
Typed unknown outcomes preserve their original command ID without challenge or
credentials; unknown is not rollback and must not trigger another completion.
An already validated native command observation survives later timeout or
delivery expiry as error-only durability metadata, including `committed` when
commitment was acknowledged. It never retains `signedIn`/`registered` success,
challenge bytes or credentials, and does not renew authorization. Middleware
body fields cannot create such an observation.

Every response is no-store/nosniff. JSON responses are synchronously buffered
and bounded; streaming, writer unwrapping and detached hooks are not supported.
Owned successful payload bytes bypass middleware writers and are flushed only
after all synchronous hooks and final validity checks. Middleware cannot change frozen browser inputs, acquire response credentials or
renew the original session/device/proof delivery validity. Earlier context
deadlines win. Use the existing session HTTP feature independently for actual
authenticated reads and logout.

## Limits and exclusions

Configure trusted host-to-tenant mapping and strict body/header/query limits.
Requests reject alternate bearer credentials, body identity/CSRF/cookie/remember
overrides, duplicate fields/headers, wrong mode and foreign origins. Selected
OpenAPI comes from the same real handlers, not the direct Go contract catalog.
Browser/WebAuthn cryptographic validity and one-use atomic effects remain the
native owners' responsibility; HTTP admission is not substitute authority.

Signup, label update and deletion are explicit selections, never defaults.
This feature does not select conditional UI, MFA fallback, recovery endpoints,
cookie-to-bearer exchange or default routes.
Choosing cookie delivery is explicit and cannot be changed by middleware.
