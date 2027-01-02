# Changelog

## Unreleased

- The session cookie and bearer issue guards also hook `FlushError`.
  Behind a writer with `FlushError` but no `http.Flusher`, a flush through
  `http.ResponseController` committed an implicit 200 past the read
  custody check and without header custody.

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Bearer authorization refuses, before revealing the continuation, an
  owner deadline whose UTC year falls outside 0 through 9999. Such a
  deadline passed in its own zone and then failed to encode after the
  one-time reveal.

- Bearer issuance refuses, with 503 `unavailable` and before revealing
  the bearer, an owner expiry whose UTC year falls outside 0 through
  9999. Such an expiry passed in its own zone, then was delivered as an
  invalid RFC 3339 header or failed to encode after the one-time
  reveal.

- Durable last-login-method opt-in, clear and withdraw answer an owner
  command result the transport cannot bind to the request with 503
  commitOutcome `unknown` instead of a bare `unavailable`, without
  echoing the owner's command. The owner may have committed.

- Administrative user anonymization answers an in-progress error it
  cannot bind to the request with 503 commitOutcome `unknown` instead of
  409 `conflict` with `none`: the attempt still in progress may yet
  commit.

- Pre-auth issuance answers a result bound to the original command but
  without a defined outcome with commitOutcome `unknown` instead of
  `none`. Such a result may describe a commit.

- Administrative user anonymization answers an admitted request whose
  owner result it cannot back, an untyped owner failure without a bound
  result, or an indefinite result after the admitted deadline with 503
  commitOutcome `unknown` instead of `none`, without echoing the
  owner's command. A typed refusal still answers its 4xx with `none`.

- Account-set select-active and enroll answer an owner receipt the
  transport cannot tie to the request, or a bound receipt without a
  defined outcome, with commitOutcome `unknown` instead of `none`,
  without echoing the owner's command. Such a receipt may describe a
  commit.

- Transfer generate and consume answer an owner receipt the transport
  cannot tie to the request, or a bound receipt without a defined
  outcome, with commitOutcome `unknown` instead of `none`, without
  echoing the owner's command. Such a receipt may describe a commit.

- Administrative user status, create and update answer an owner result
  that claims a commit the transport cannot back with commitOutcome
  `unknown` instead of `none`, still without echoing the owner's
  commandID. That covers a status projection that fails validation and
  a create or update commit without a valid command, which now answers
  503 `unavailable` instead of 409 `conflict`. Such an answer may have
  committed, so it no longer reads as nothing having happened.

- Profile update answers a malformed session cookie with 400
  `invalid_request` instead of 503 `unavailable`, so a browser fixes its
  input instead of retrying.

- Revoke-one, revoke-other and revoke-all answer an owner result that
  names a command but fails to match the original with commitOutcome
  `unknown` and the original commandID instead of `none`. Such an
  answer may have committed, so it no longer reads as nothing having
  happened.

- Account-set select-active, enroll and rebind answer
  `session.ErrInvalidToken` with 400 `invalid_request` instead of 503
  `unavailable`. That covers a malformed account-set slot cookie, so a
  browser fixes its input instead of retrying, and the same error
  returned by an owner callback such as rebind's ReadMember.

- **Breaking:** the deletion request and confirm routes answer an outcome
  that may have committed with 503
  `{"commitOutcome":"unknown","error":"unavailable"}` instead of 202, like
  the rest of the package, and name no `commandID`: an owner's error
  alone no longer supplies a disclosed command, and neither route has a
  command the transport can bind (confirm's admission carries the request
  command that issued the confirmation, not the confirmation's own). The
  client recovers by retrying: the same request with the same
  Idempotency-Key, or the same confirmation. A 503 without `commitOutcome`
  still means nothing was committed.

- Ban, unban, suspend and restore disclose a command ID and outcome only
  when a typed outcome error from the owner names the same command and
  outcome as its result; a mismatched error now answers with
  `commitOutcome` `none`. The command ID always comes from the result,
  never from the error.

- Audit retention policy update, privacy archive hold and the ban, unban,
  suspend and restore routes answer an error-free committed result with
  200 when the request was cancelled or its deadline passed after the
  owner returned. They answered 503, which hid the commit (ban and the
  status routes with `commitOutcome` `committed`).

- Session refresh no longer rotates a session after an operation
  middleware has already committed the response. Before, the rotation
  still ran, so the browser kept its old cookie for a session that had
  just been replaced and was in effect signed out. Session responses now
  also scrub a planted `Location` header at commit.
- Pre-auth flow issuance no longer issues a flow after an operation
  middleware has already committed the response. Before, the flow was
  issued and the body answered `issued` with a flow cookie the browser
  never received.

- `ProfileGetConfig` refuses implicit JSON and text serialization with
  `session.ErrSecretSerialization`, like every other redacting value in the
  package, instead of `identityhttp.ErrInvalidInput`.

- Cookie signout from an authenticated session that sends no CSRF token is
  now refused with 403 before rate admission, read freshness and the domain
  owner, so a transient in those steps can no longer turn that definite
  denial into 503 (or an exhausted budget into 429). A present token still
  takes the transactional check after admission. That 403 now carries no
  commandID, middleware after admission does not run for it, and
  `SignOutState.Attempt()` reports it as not attempted.
- The administrative user create and update handlers answer a committed
  result as committed (200, with the command ID) even when the caller's
  deadline passed after commit or the user projection was withheld; the
  user is then omitted. They answered 503 with no outcome, or a deadline
  error.
- Administrator anonymization and the audit legal hold routes answer a
  bound committed result as committed (200, with its body) when the
  request was cancelled or its deadline passed after the owner returned.
  Cookie label update answers 503 with `commitOutcome` `committed` and the
  command ID, without a fresh synchronizer. They answered 503 with no
  outcome.
- Administrator anonymization keeps the command ID and outcome of a bound
  unknown, conflicting, in-progress or uncommitted result whose matching
  typed failure arrives after its deadline passed; it answered 503
  `{"commitOutcome":"none"}`.

- `AuditLegalHoldRate.AdmitAuditLegalHold` now takes the exact
  `operationID` of the route it admits; `organizationhttp.AdminRateLimiter`
  implements it.
- The deletion request and confirm routes answer
  `identity.SoleOrganizationOwnerError` with 409 `{"error":"sole_owner"}`
  (the user is the only owner of an organization in some state) and
  `identity.OrganizationOwnershipUnboundedError` with 409
  `{"error":"ownership_unbounded"}`; nothing changed. The 409 descriptions
  name every error code. A same-key request replays it; a refused confirmation is spent.

- The deletion request route's 503 now says to retry with a new
  Idempotency-Key. The confirm route has its own 503 (only before the
  confirmation is reserved; retry it), 202 (the confirmation stays reserved;
  repeat it), 403 (a refusal after reservation may have spent it) and 409 (already
  spent) texts. `DeletionConfirmAdmit` is keyed on the request command that
  issued the confirmation.

- Add `NewAdminUserReadFeature` for `GET /v1/user/get` and
  `GET /v1/user/list` over an `AdminUserReadService` on the shared
  administrative quota. An unknown user, a user outside the mapped tenant
  and a refused target all return the same 404; list takes comma-separated
  statuses, a limit of 1..100, an optional cursor and an optional exact
  identifier filter.

- Add `NewDeletionOperations`: POST `/v1/deletion/request` and POST
  `/v1/deletion/confirm` for the fresh ordinary password-browser
  self-service deletion. Request takes `{"proof": ...}`, the unchanged
  proof object POST `/v1/password/verify` returned for action
  `identity.deletion.request`, with the original cookie, stored synchronizer
  and one Idempotency-Key. It loads the original signed record through
  `DeletionConfig.Proofs`, refuses one that does not match the object with
  the owner's own 403 `forbidden`, so the answer does not say which layer
  refused, and passes it to the owner as `DeletionRequestInput.Proof`. No
  password reaches this route. It releases the one-use confirmation only in
  the response that issued it. Confirm takes it from the same session,
  without a retry key, answers deletion-pending and clears the session
  cookie, and also clears it on a 401. The owner must call each route's
  admit exactly once before committing; both answer 503 only when nothing
  was committed.

- Select `POST /v1/user/create` with `AdminUserStatusConfig.Create` over an
  `AdminUserCreateService`: a schema version and 0..64 typed fields, a safe
  initial User with a server-derived ID, 409 for a reused key with another
  intent and 403 for a field the administrator may not write.

- Session get, refresh, transfer get, anonymous get and account-set handlers
  judge an admitted session with `session.Session.LifetimeAcross`, so a
  session stamped on the database clock or another host up to
  `identity.MaximumStampLead` ahead of this host reads as authenticated
  instead of failing with 503.

- Select `POST /v1/user/update-admin` with `AdminUserStatusConfig.UpdateAdmin`
  over an `AdminUserUpdateService`: versioned typed fields, a safe User
  result, 409 for a stale version and 403 for a field the administrator may
  not write.

- Select `POST /v1/user/suspend` and `POST /v1/user/restore` with
  `AdminUserStatusConfig.Suspend`/`.Restore` over an `AdminUserSuspensionService`.
  A suspension is distinct from a ban: restore lifts only a suspension.

- Add a separately selected sibling-session revocation port that supplies one
  original canonical event identity after successful original subject admission.
  Keep the existing strict wire, legacy owner and ambiguity/recovery behavior.

- Expose bounded reading of the existing exact account-slot cookie for explicit
  account-set-aware transports without changing default session routing.

- Mount opt-in keyed browser self-profile updates with original-cookie,
  stored-session CSRF and versioned, explicitly selected field policy.

- Add opt-in current-subject profile reads over the original HTTPS cookie and shared safe quota, with explicit redacted fields and lossless versions.

- Add opt-in privacy export requests for the original password browser.
  Borrow the password only for native reauthentication and return an
  opaque queued job only after the native owner confirms commit.

- Add the opt-in browser bearer authorization transport. Return only
  a committed one-use continuation for the exact trusted target, using
  the original browser session and stored synchronizer.

- Add an opt-in bearer issuance transport for the exact continuation,
  verified Origin, and IP admission. Deliver only the native owner's
  committed result in the selected response format.

- Opt into grant-bound SSO recovery on the existing preauth endpoint.
  Only fresh native issuance writes the isolated recovery flow cookie;
  ordinary preauth methods and session cookies remain unchanged.

- Add separately selected browser revoke-other and revoke-all operations.
  Preserve the native command outcome and clear the original cookie only
  after a committed revoke-all that explicitly includes the current session.

- Opt into versioned sibling-session discovery and exact revoke-one for the
  original password cookie and stored synchronizer. Keep the ordinary list
  projection and cookies unchanged.

- Add independent HTTPS saved-locale read and write operation constructors.
  Preserve the native owner’s exact retry, version and absence semantics.
  Describe the selected native original ordinary-session profile without
  restricting reusable transport to password sessions.

- Resolve original signed browser-device correlation for administrator
  anonymization password verification. Passwordless keyed retries need no
  device cookie; the endpoint never issues or renews device custody.

- Offer opt-in keyed HTTPS user anonymization using the original administrator
  cookie, stored CSRF and shared administrator quota. Passwords are ephemeral;
  only original committed pending admission is returned, with exact decimal
  version strings and no cleanup-completion claim.

- Offer independently selected HTTPS archive hold placement and release with
  original-cookie CSRF, an exact request key and shared administrator quota.
  Return only the original committed command, hold version and audit receipt.

- Offer the opt-in HTTPS Audit Export with original-cookie CSRF, an exact retry
  key and shared administrator quota. Return bounded JSON Lines or CSV with
  the original protected audit ID, exact content digest and optional cursor.

- Preserve optional retained-query investigation handles in audit search and
  list responses. Lists return the handle and lowercase query digest together
  or omit both; malformed native handles fail before disclosure.

- Add opt-in HTTPS audit search with exact indexed filters, an ordered
  redacted projection, and a keyed normalized-query digest.

- Preserve opaque audit-list cursor version prefixes unchanged.

- Add opt-in audit listing on mapped HTTPS tenants using the original
  session cookie and shared administrative admission.

- Add the opt-in original-cookie transport for one protected audit record.

- Offer an opt-in keyed Audit retention policy update with the original
  HTTPS session cookie and stored CSRF. Charge the shared administrative
  quota after native authorization and return only committed receipt data.

- Offer an opt-in repeatable HTTPS cancellation POST using the original cookie
  and stored CSRF. Acknowledged download denial reports retained cleanup, not
  a successful deletion.

- Offer an opt-in HTTPS GET for owner-authenticated export status, returning
  the retained job version but no grant, object name or archive content.

- Offer explicit HTTPS issue and one-use download operations for ready privacy
  exports, with original cookie custody and verified JSON-only delivery.

- Expose explicitly selected original-cookie routes to read durable
  last-login state, opt in, clear an observation, and withdraw consent.
  Preference retries return only the original command outcome.

- Opt ordinary cookie sessions into the encrypted companion cache for GET.
  Keep the original credential, owner and validity deadline; clear the
  companion only after the existing native signout succeeds.
- Describe the optional companion as plain-text cookie content so the
  OpenAPI 3.1.1 router can construct the selected routes.

- Expose opt-in keyed browser label edits using the exact current stored
  proof. Standalone replay returns only the original outcome; fresh success
  returns the replacement proof without setting any cookie.

- Opt in to owner-only browser session inventory. The original cookie and
  current policy admit a bounded device page without renewing credentials.

- Restore a lost original slot cookie through fresh primary possession and
  stored CSRF, without replaying enrollment or renewing either deadline.

- Enroll an original browser session into an opted-in account set over HTTPS.
  Only fresh committed enrollment delivers its assigned original slot cookie;
  same-key command replay returns metadata only.

- Use one primary-selected original slot for both session reads and logout.
  Missing, inactive or expired selected custody never falls back to another
  account. Confirmed logout revokes and clears only that slot.

- Offer keyed HTTPS account selection for an already enrolled browser.
  Verify both original cookie slots and stored synchronizers. Keep the
  original caller on retry and never deliver a replacement session cookie.

- Optionally deliver server-sealed pending browser-container custody with an
  acknowledged password pre-auth flow, without admitting any account.

- Opt in to a fixed source and target HTTPS session transfer. Generate a
  proof from the current browser session and synchronizer; redeem it at the
  original target with its flow cookie. Only the first acknowledged commit
  discloses a response-only bearer. A separate target read never falls back
  to ordinary session, guest or cached admission.

- Opt in to opening a transfer target browser flow through the existing
  pre-auth route. Login options are rejected by both HTTP and OpenAPI for
  this profile; opening the flow does not transfer a session.

- Select host-local last-login hint read, check and clear routes. Clear uses
  the current primary session and stored synchronizer, without signing out.

- Let authenticated session reads opt into an explicitly configured display
  projection. Keep it separate from principal, session and authority data;
  leave unselected reads, sign-out and refresh unchanged.

- Add explicit cookie-only session refresh with a current-version
  precondition, exact origin and synchronizer validation, and
  commit-gated replacement cookies. Authenticated session reads include
  the safe decimal version header.

- Independently opt into administrator revoke-all with only the original
  HTTPS session cookie, exact mapped Origin and stored synchronizer. Charge
  the shared administrative quota after authorization and return the exact
  count with a positive session-only subject version, including zero-count
  repeats; failed or unknown outcomes never confirm a transition or alter cookies.

- Opt into exact single-session administrator revocation with the original
  HTTPS cookie and stored synchronizer. Charge the shared administrative quota
  after authorization; repeat no-ops omit the version, and native errors never
  disclose a partial result or change cookies.

- Opt into the administrator session list using only the original HTTPS
  cookie and an exact target. Return a bounded safe page and charge the
  existing administrative quota after current authorization.

- Select administrator user ban and unban HTTPS routes independently. Require
  the original session synchronizer and one idempotency key, share the admin
  quota, and return only the safe status and pending cleanup receipt.

- Optionally select a borrowed ordinary-GET session projection, including a
  bounded encrypted cache. Original owner custody and expiry remain mandatory;
  protected metadata and signout continue using the native primary. Omission
  preserves existing reads, and a selected denial/error has no second-reader
  fallback.

- Optionally clear the separate browser-readable synchronizer cookie with
  confirmed native cookie logout. Wrong CSRF, failed or unknown outcomes clear
  neither cookie; bearer logout and colliding scopes reject this selection.

- Recheck original guest and permanent read custody at final response
  commitment; expired results return unavailable without identity metadata.

- Independently select guest recognition on cookie session GET. Guests appear
  only in an unprivileged anonymous projection, never verified authentication.
  A present permanent cookie always selects permanent validation with no guest
  fallback. Original source/session deadlines remain enforced after hooks.

- Allow explicitly selected target-bound phone-password recovery pre-auth
  profiles alongside login methods. Recovery forbids every remember member,
  carries zero session policy and requires no lifetime configuration when
  selected alone. Existing login defaults and session lifetimes are unchanged.

- Require a canonical target-binding owner when selecting phone SMS-code
  pre-auth initiation, including default and method-specific selections.

- Select original target-bound initiation with a trusted identifier binder.
  Phone/password requires the binder, derives custody after shared IP admission
  and verifies the prepared intent before issue. Unselected methods still
  reject identifiers; selected OpenAPI describes the dependent input contract.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Bind session transport to current public HTTP and session owners, using
  authentication v2 and authorization v3 values without changing admission.

- Align owned capability dependencies with the v2 issuer-scoped contracts.

- Allow opt-in named login-method profiles on original browser-flow initiation.
  Each selection retains its issuer's fixed action, callback and policy under
  the same origin, cookie, device and rate protections. Unselected names deny
  before owner work; existing remember-only profiles remain unchanged.

- Add an explicit browser-device flow profile with a server-random, scoped,
  non-authenticating correlation cookie. Existing valid devices retain their
  original expiry across fresh flows; invalid custody denies before preparation.
  Both new cookies remain success-only and protected against hook forgery.
  Existing flow-only constructors and feature selection are unchanged.

- Add a separate opt-in original browser-flow feature with concrete OpenAPI
  request/outcome schemas and secure success-only cookie metadata. Existing
  session-read/signout selection remains unchanged; omitting this contribution
  exposes neither initiation route nor advertised operation.

- Add explicit original browser-flow initiation through the selected session
  issuer, with strict HTTPS/origin/input admission and shared IP rate limiting
  before preparation. Preserve the once-resolved remember policy, original
  five-minute timeline and native outcome on lost delivery. Replay, ambiguity,
  failed delivery and malformed cookie attributes cannot emit a flow cookie.
  Selected feature/OpenAPI and complete runtime qualification remain pending.

- Use the shared strict cookie decoder for session reads, metadata and
  self-signout. Credential values and malformed sibling values are no longer
  silently whitespace-normalized; they deny before owner access. Existing
  selected token validation, bearer isolation and success-only clearing remain.

- Adopt owned public probe middleware composition so protected metadata and
  selected liveness/readiness routes share hooks without sharing session
  authority, exposing credentials or weakening fixed readiness responses.

- Add explicitly selected protected OpenAPI routing through real session reads
  and revision-fenced administrator authorization, retaining cookie/bearer
  separation, original authority expiry, shared rate budgets and exact immutable
  document bytes. Metadata is never implicitly public or selected.

- Qualify the real GET/self-signout feature through the shared secure router,
  retaining cookie/bearer separation, owner-produced hook state, transactional
  logout and the canonical single rate admission.

- Preserve real phase and response ownership when selected composition appends
  middleware to existing session handlers. Frozen network/origin policy and
  borrowed domain owners are reused; no extra authentication, rate admission
  or caller-config reconstruction is introduced.

- Add real typed self-signout stages and opt-in feature middleware composition.
  Preserve primary revalidation, atomic CSRF, single rate admission and original
  command/outcome/recovery; hooks can observe detached attempted results but
  cannot clear cookies on denial or replace owner inputs. Share the existing
  response guard without changing cookie serialization or direct constructors.

- Expose typed execution phases on the real session-read handler through
  `NewGetHandlerWithMiddleware`, with opaque credential-free principal access,
  single owner authentication/rate admission and original validity checks after
  hooks. Response protections also cover hook short circuits and attempted
  header removal. Existing constructors retain their transport and response
  contracts.

- Contribute real session GET/logout wire schemas to selected OpenAPI 3.1.1,
  preserving optional credentials, cookie/bearer separation, conditional CSRF,
  exact success clearing, structured recovery errors and dispatcher denials.
  Domain opaque credentials and runtime configuration are never schemas.

- Add typed opt-in selection of the real session read and self-signout
  handlers, with canonical owner/policy/schema bindings and explicit cookie
  versus bearer CSRF metadata. Reject zero-value services before exposing
  either route. Full wire OpenAPI and reference/browser qualification remain
  in development.

- Add opt-in `POST /v1/session/signout` with explicit cookie/bearer selection,
  exact trusted origin, bounded canonical token channels, primary transactional
  CSRF and safe-route admission before mutation. Clear only the selected
  transport on confirmed success; retain original command/outcome/recovery
  on ambiguity, cancellation and delivery error without automatic retries.

- Add opt-in `GET /v1/session/get` with explicit cookie/bearer selection,
  trusted HTTPS tenant mapping, strict credentials, canonical safe-route rates,
  and credential-free original session/expiry/refresh metadata. Reading never
  changes session or transport state. Full feature/router/OpenAPI composition,
  signout and release qualification remain in development.
