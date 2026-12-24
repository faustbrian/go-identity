# PostgreSQL session storage

## Guarded canonical family event and cache confirmation

See [the selected family profile](canonical_family.md) for the original replay
guard, schema-first opt-in capture and bounded family-cache confirmation.

## Completed password/recovery-code rotation

`NewPasswordRecoveryRotationExecutor(pool, RotationExecutorConfig)` explicitly
selects sessions created by the genuine password plus recovery-code completion
owner. Supply the same primary `SessionService` that authenticates the original
MFA record and the matching native password admission profile. Compose it with
the existing `session.SessionRotator`; no root API, private store or transaction
is added. Existing default, TOTP and secondary-OTP selections remain unchanged
and do not admit recovery-code provenance implicitly.

Rotation preserves the original primary authentication, consumed recovery set,
confirmed factor enrollment, remember choice, absolute expiry and family. It
does not verify another recovery code, clear consumed state or renew login
freshness. Native current password/directory/policy, confirmed TOTP enrollment
and account-wide factor authority are fenced with source CAS, digest retirement,
audit, lifecycle and the receipt in the same Work. The final credential/deadline
checks run again after factor/session waits. Existing MFA and rotation histories
are required; no new migration is needed.

Only a newly committed result can reveal the successor token and version-bound
synchronizer. Original replay/recovery never delivers a credential or changes
the historical proof. See the [native consumer walkthrough](../../reference/session_password_recovery_rotation.md).

## Active-team preference prerequisites

Install `TeamSelectionMigrationSource` through the same session migration
history before enabling a preference writer. It adds one current row per
session with a separate preference revision, and does not backfill or change
incumbent session rows. An explicit clear is a paired SQL absence; deleting
the session removes the preference row in the same transaction.

`TeamSelectionFields` encodes the exact original structural session, selected
scope or clear intent, original exclusive deadline, and expected preference
version. `TeamSelectionFromFields` reconstructs them for the protected
organization operation. These helpers neither authenticate nor persist a
preference. The caller must preserve and recheck original authentication,
current membership and policy at the committing boundary.

`NewTeamSelectionEffect` provides the session-owned compare-and-set inside
the registered organization Work. `Apply` persists only the preference and
`Check` compares the original session, deadline, and exact changed row before
commit. This is not a standalone authenticator, command or retry owner; the
organization participant still owns current member and synchronizer checks.

`Repository.ReadTeamSelection` reads the exact current session and its
preference without updating either. A missing row is explicit none at
revision zero; a cleared or older-generation row keeps its revision for
the next CAS without exposing team IDs. The result is a structural
observation: disclose a selected team only after the native caller's
original session admission and current membership checks.

## Protected operations from an original magic-link session

`OriginalMagicLinkSessionAdmission` derives the exact original directory,
verified email and user-policy expectations from a selected single-factor
magic-link session. It does not authenticate or renew that session. Authenticate
the original bearer with the native magic-link session service and freeze the
same record with `OriginalSessionFields`. In protected Work, check the exact
returned authority and identifier versions, then require that original session
and enforce the operation's CSRF and original expiry before commit.

## Protected operations from an original OTP session

`OriginalOTPSessionAdmission` derives the original directory, exact verified
email/phone identifier and user-policy expectations for an explicitly selected
single-factor OTP source. It does not create a password credential or broaden
`OriginalSessionAdmission` or the ordinary password reader. Validate trusted
composition with `OTPAdmissionConfig.Validate`.

Authenticate the separately submitted opaque bearer with `NewOTPSessionService`,
freeze that same original session into the server-owned command using
`OriginalSessionFields`, and retain its original audience, origin and lifetime.
Cookie consumers still require the trusted origin and original synchronizer;
this derivation does not supply either check. In protected Work, fence the
returned values with `RequireActiveDirectoryAuthority`,
`RequireVerifiedIdentifier` and `RequireActiveUserAuthorization`, followed by
`RequireSession` for that same original. Recheck temporal validity after waits
and before commit. Removed, reverified, reassigned or stale identifiers must
deny rather than resolve another address or credential.

These expectations and session possession grant no permission and provide no
fresh action proof. In particular, setting a first password still requires its
own fresh, action-bound, one-use proof and the consuming password operation's
authorization. Historical OTP challenge expiry does not renew or replace the
issued session's own lifetime.

## Optional last-login method observation

Install both steps of `LastLoginMethodMigrationSource` before selecting
`NewPasswordSigninEffectWithLastLoginMethod`. The separate constructor is
for the ordinary native email/password effect only; the default constructor
does not read or write this storage. The selected effect updates at most one
existing, exact tenant/user/namespace consent row inside the original session
and pre-auth transaction. The matching notice and prior consent must have
existed before the original proof. An absent, withdrawn or mismatched row is
not recreated. A delayed older success cannot replace a more recent method.

Retention is calculated from the original authenticated proof time, not commit
or recovery time. Recovery is observational. The signin effect never grants
consent. It also never adds an HTTP route.

For durable user preferences, install `LastLoginMethodPreferenceMigrationSource`
and `LastLoginMethodErasureMigrationSource` after the validated base storage.
Use `NewLastLoginMethodPreferenceExecutor` for an explicitly selected ordinary
password cookie profile. Pass it an intent prepared by the same primary session
service. It checks the current user, credential, policy and the state-named
synchronizer inside the original command transaction. Opt-in grants consent
for the selected notice, clear preserves consent, and withdrawal deletes that
preference. A successful response or recovery acknowledges the command; it does
not return a new session or prove the preference still exists.

For browser retries, `NewLastLoginMethodPreferenceCommand` uses the existing
request-key history. It binds the key to the original authenticated cookie
session, action and selected privacy scope. An exact retry returns the original
command outcome; it cannot reapply consent after withdrawal. Different actions
have independent request-key scopes. The adapter does not mount HTTP routes.

Use `session.NewLastLoginMethodReader` with the native repository for authorized
self-read. The repository alone is a structural adapter and does not authorize
its caller. The clear cutoff prevents older proofs from repopulating the hint,
including while an older supported password binary is running. Terminal account
updates erase all of that user's tracking namespaces in the same transaction;
physical deletion still uses the scoped foreign key. Before selecting the
terminal-erasure migration, verify every identity-terminalizing role has schema
`USAGE`, table `DELETE`, and `SELECT` on the tenant and user key columns. The
migration adds no grants; an unselected installation has no such dependency.

## Browser account-set commands

Install `AccountSetMigrationSource` and `AccountSetEffectMigrationSource` in
that order in the existing migration history, alongside request-key, counter,
audit and lifecycle storage. `NewAccountSetExecutor` opts in to one exact HTTPS
origin and audience, independent retained container digest and CSRF keys, an
absolute container lifetime, and a maximum number of retained accounts.

The trusted transport selects the container locator and supplies a distinct
opaque credential already held by the original browser flow. Retain that
custody across an uncertain first enrollment; this adapter never issues or
reveals it. `Enroll` at version zero accepts one original cookie session and
its synchronizer. Later enrollment and selection require both original cookie
sessions and their separate synchronizers. Full sets deny new membership
without eviction.

`ReadContainer` authenticates the original container credential against the
primary and returns only the current member routing projection with the
container's original absolute expiry. It does not authenticate a member,
renew a deadline, change the selection, or choose another account. Consumers
must prove the selected member's original session independently.

`SelectActive` compares the original expected set version and changes only the
locator. Both sessions keep their own user, family and deadline. Ordinary
revocation remains independent, and this profile never chooses another account
implicitly when the active original is no longer authorized. Retrying the same
request with its original caller and intent returns only the journal receipt,
including after a lost commit acknowledgement. No retry issues a session or
extends a deadline. The executor does not expose a route or change existing
cookie transports. Disabling it retains the optional history.

A transport that presents an explicit original caller slot supplies its
primary-observed member session in `ExpectedCurrentSessionID`. Native
admission compares it to the original cookie's authenticated session before
resolving the request key or recovering a receipt. It is not the active slot
after a switch, and existing direct callers may leave it empty.

## Origin-bound transfer reader

Install the opt-in `TransferMigrationSource` after the selected session schema
and before enabling `NewTransferredSessionService`. The forward-only suffix
creates an empty link table and bounds its foreign-key lock wait to five
seconds. It neither rewrites nor backfills existing sessions. Disabling the
reader leaves the additive schema in place; ordinary session lookup is unchanged.

The selected response-only reader checks the child, its exact stored target,
and the original source/family versions on primary. It reuses the native
password authority read and never renews the earliest validity. A source change
or withdrawal denies the child; revoking the child has no effect on the source.
This module's read selection does not generate or consume transfer proofs.

## Native transfer proof generation

Compose `NewTransferGenerator` with the same primary session, request-key,
preparation, risk-counter, capability, audit and lifecycle owners used by the
selected executor. Install their existing schemas and the target pre-auth
schema. Configure the exact source HTTPS origin and the target opener's
origin, audience and policy revision; the request cannot choose them.

Open the target flow first. At the source, call `Generate` with the original
password session cookie, its CSRF synchronizer, the target flow ID and a stable
request key. Only the first successful execution returns the one-use transfer
proof. A retry of the original request can observe its outcome, never the
proof. Keep the source cookie and synchronizer on the source origin. Generation
does not consume the target flow or issue a target session.

## Native transfer redemption

Compose `NewTransferConsumer` with the same generator and the target opener's
retained pre-auth lookup keys. Install `TransferMigrationSource` and both
`TransferIssuanceMigrationSource` steps. Call `Consume` with the one-use proof,
the exact target flow and its cookie, and a stable request key. The selected
origin and network must come from trusted transport admission. Do not send the
source browser credential to the target.

Only a newly acknowledged commit returns the child and its bearer. The child
keeps the original source family and lifetime; it gets no login cookie or new
freshness. Pass that bearer only to `NewTransferredSessionService` at the
configured target origin. Matching retries return receipt metadata only.

For a pending or uncertain outcome, retain `TransferConsumeRecovery` in the
native caller and use `Recover` with a current authenticated decision context
for the original actor and target action. This remains metadata-only after
the original credentials expire. The native recovery value is not a browser
token and cannot be serialized.

`TransferIssuanceMigrationSource` prepares the optional redemption issuance
history. Run the other selected issuance-purpose migrations first, including
`MFASigninMigrationSource` when selected. Pass the resulting validated purpose
constraint and two later permanent versions. The first step adds the redemption
purpose without scanning retained rows under its exclusive lock; the second
validates those rows. This schema does not enable a redemption service.

## Online Audit retention policy update

Construct `NewAuditRetentionPolicyAdministrator` on the native password/TOTP
session graph after applying Audit migration 9 and provisioning the explicit
online updater grants. The borrowed pool must use the same primary as the
session, command journal, policy revisions, protected audit, and outbox.
Policy must grant the deployment target, the operation's keyed admission,
and the original actor's command observation and recovery. No constructor
initializes policy, mounts a route, or grants retention pruning.

Call `Update` with the original cookie, CSRF, a scoped idempotency key and
the proposed version, durations, reason and effective boundary. A retry of
the exact intent can recover the original committed result after a newer
policy takes effect; changing the proposal or session changes the intent.
An accepted future revision does not become active before its primary-time
boundary, and an uncertain result is not proof of acceptance or activation.

## Single-session administrator revocation

Install `AdminRevokeMigrationSource` after the single-session revocation
journal and any selected legacy issuer-end-session suffix. Apply expansion and
validation in separate runner transactions before enabling the writer. The
expansion keeps the existing purpose check and rows; it does not scan the
journal under the exclusive lock. Disable the writer to roll back adoption;
keep the expanded journal for historical recovery.

Use `NewAdminRevokeExecutor` with the same primary password/TOTP session
reader passed to `session.NewAdminRevokeService`. On an unknown commit, use
`RecoverAdminSessionRevoke` with the original command and current authenticated
actor authorization. Do not interpret a new no-op as recovery of the original
result.

## Administrator session-set revocation

Install both steps from `AdminRevokeAllMigrationSource` before enabling
`session.NewAdminRevokeAllService` with the shared native executor. Use
`Load` for an online concurrent index build, or `LoadOffline` for an
explicit bootstrap or maintenance window. The two index histories have
different checksums; do not switch profiles after applying either one.

The service revokes only the exact target user's active sessions, across
all audiences. A committed zero count still advances the session-only
subject version. On an unknown commit, use `RecoverAdminSessionRevokeAll`
with the original command and current actor authorization; a later command
does not recover the original count.

## Native enterprise OIDC issuance

Install `CSRFMigrationSource` when issuing CSRF-bearing sessions, and install
both steps of `SSOOIDCSigninMigrationSource` before enabling enterprise
issuance. Choose the validated installed purpose constraint and two unused
permanent versions. If social OAuth is in use, install its expansion first.
The enterprise expansion preserves the existing predicate and rows. It defers
its populated-row validation to the second transaction. To roll back adoption,
disable enterprise issuance; retain session history.

Register the SSO callback's existing native coordinator participant. After it
authenticates the original browser and verified provider result, freeze the
account and `SSOOIDCSigninSessionFields` in the exact command. In Apply, pass
that command and original browser to `NewSSOOIDCSigninEffect`'s `Apply` method
after the capability participant provisionally consumes the original grant.
Supply the real organization's `OrganizationSessionAuthority` on the same
primary. The effect enforces current linked account, known-empty MFA, policy
and selected membership, and stages a new session/family plus one-use browser
effects. Call `CheckCurrent` in final admission after later SSO and audit/outbox
writes. All errors must abort the whole Work. `Recover` votes on retained
issuance only and cannot recover a bearer or imply current access.

This effect does not exchange authorization codes, choose roles, own HTTP
routes or disclose credentials. For subsequent authenticated reads and local
logout, supply the same `SSOOIDCSessionAdmission` to
`SelectedSessionAdmissionConfig.SSOOIDC` and `RevokeOneExecutorConfig.SSOOIDC`.
Set its method to `sso-oidc`, credential kind to provider, and owner to `sso`.
Use `NewCookieRevokeOneExecutor` with the issued synchronizer's keys. The reader
and strict logout require the exact linked account, current member, user policy
and original known-empty factor generation. They never fall back to another
authentication method. This is local cookie logout, not provider logout.

### Selected enterprise OAuth2 issuance

After applying the OIDC issuance history, install both steps of
`SSOOAuth2SigninMigrationSource` using unused permanent versions. The first
transaction adds the OAuth callback purpose without rewriting history; the
second validates the populated constraint. Disable the selected writer to roll
back adoption; do not drop either history.

For an existing member selected by the authenticated enterprise OAuth2
callback, bind the prospective record with `SSOOAuth2SigninSessionFields` and
use `NewSSOOAuth2SigninEffect` with the exact `sso-oauth2` provider profile.
Apply after the original OAuth-only state is provisionally consumed; call
`CheckCurrent` before the original transaction commits. The writer stages the
same session, family and browser effects, with a separate issuance recovery
domain. It neither exchanges the provider code nor authorizes session reads.

When the callback has already selected a provider-owned organization update,
pass its `SSOOAuth2OrganizationUpdate` to `ApplyWithOrganizationUpdate` instead.
It runs once in the original Work after native session and browser writes,
before the first organization fence. Return every error so the coordinator
rolls back the update and session effects together. The callback preserves the
original linked member and session authority; this hook does not select or
authorize membership, claims or roles. `Apply` keeps its existing behavior.

For current-authority cookie reads and local logout, pass the same
`SSOOAuth2SessionAdmission` to `NewSelectedSessionServiceWithSSOOAuth2` and
`NewCookieRevokeOneExecutorWithSSOOAuth2`. OIDC may still be selected separately
in both configurations. OAuth2 requires the original linked credential,
organization membership, known-empty MFA generation and user policy. It
cannot fall back to another login profile or be used as a bearer credential.

### Selected enterprise SAML issuance

Apply both `SSOSAMLSigninMigrationSource` steps after the validated OAuth2
issuance expansion. Use two unused permanent versions after that history.
Disable the SAML writer to roll back adoption; retain both migration steps and
existing issuance records.

For the original linked SAML user, bind the prospective session using
`SSOSAMLSigninSessionFields` and select `NewSSOSAMLSigninEffect` with method
`sso-saml`, credential kind provider and owner `sso`. The native callback owns
signed assertion validation and reserves both replay IDs in the same Work
before calling `Apply`. The effect requires original capability custody,
consumes the dedicated browser flow, and stages the session, family and
issuance record. Supply the real `OrganizationSessionAuthority`. Call
`CheckCurrent` after other effects and before commit; any error aborts Work.
`Recover` votes only on the original retained issuance, never a bearer.

Use `ApplyWithOrganizationUpdate` only when the SP callback has already
selected a provider-owned organization update. The typed SAML organization
owner runs in the same Work after the native session and browser writes and
before the first organization fence takes its lock. Return any error so the
coordinator can roll back the update, session and replay effects together.
The session effect does not select or authorize claims or roles.

This effect does not select a provider, install a route, or enable reads or
local logout for SAML sessions on its own.

Select `NewSelectedSessionServiceWithSSOSAML` for the resulting cookies, and
pass the same `SSOSAMLSessionAdmission` and owner to
`NewCookieRevokeOneExecutorWithSSOSAML`. Give the latter the retained session
synchronizer keys. Selection can coexist with explicit OIDC and OAuth2 profiles
on the same deployment, policy namespace, and audience. Missing membership,
linked credential, or original known-empty factor authority denies use. This
revokes the local session; it does not send a SAML logout request to the IdP.

## Combined password and OAuth admission

`SingleFactorSessionAdmissionConfig.OAuth` independently selects the exact
`oauth`/provider/`identity/oauth` profile beside the existing `Verified` profile.
The native reader performs its original lookup once and selects from immutable
stored provenance, without falling back after denial. OAuth retains the linked
provider credential and original known-empty factor generation. All selections
share deployment, policy namespace and audience and participate in cache custody.
Configure the same frozen selection for reading and revoke-one execution; caller
and target retain their own original method. Nil preserves existing behavior.

## Organization-selected password sessions

Selection is a logical organization operation, not a second session command.
`OrganizationSelectionFields` freezes the exact original session, explicit
organization/clear and exclusive admission deadline. Its inverse reconstructs
structure only, never bearer custody, permission or renewed authority.

Install `OrganizationSelectionMigrationSource` at an unused permanent version
after the session history. `NewOrganizationSelectionEffect` lets the native
organization participant enlist one exact session CAS in its original Work:
authenticate the bearer, call `Lock` before organization/member locks, require
the target's actual active membership and policy, call `Apply`, then call `Check`
from its final commit phase. Declare `session.organization_changed.v1` with the
exact source/successor session versions and required protected
`identity.organization.change_active` audit. The existing coordinator owns the
sole command, transaction and required audit/outbox. Recovery delegates the
session participant's vote to `Recover`; it never replays the mutation.

The organization PostgreSQL owner must supply `OrganizationSessionAuthority`:
derive a canonical tenant-plus-organization key, use its aggregate authority
epoch (not a member epoch), require current active membership, and fence both in
the same Work. Configure identical `OrganizationPasswordSessionAdmission` in
`SelectedSessionAdmissionConfig.OrganizationPassword` and
`RevokeOneExecutorConfig.OrganizationPassword`. Ordinary readers remain opted
out. Selected reads retain every original primary dimension and the earliest
contributing evidence deadline, at most20 seconds; removal/archive, changed
epochs, missing authority and expiry deny without stale or unselected fallback.

Only single-factor password/bearer selection is enabled by this adapter profile.
Cookie, MFA and passkey selection require their own explicit owner composition;
they are not downgraded. A selector changes only one session version/vector;
token, family, original authentication, activity and expiry remain unchanged.
This module supplies the session-owned effect and authority seam, not a complete
organization selector endpoint or an application-written membership store.

## Passkey primary with confirmed TOTP

`MFAPasskeySessionAdmission` explicitly selects RP mapping plus the MFA owner's
current confirmed TOTP enrollment and account-factor generation. It is separate
from `PasskeySessionAdmission`, which requires known-empty MFA. Use the same
selection in `NewMFAPasskeySessionService` (or `SelectedSessionAdmissionConfig`)
and `RevokeOneExecutorConfig.MFAPasskey`; neither may fall back to a single-factor
reader. The borrowed `MFAPasskeySessionAuthority` supplies mapping evidence only,
not factor proof. Primary reads retain the earliest contributing 20-second
validity bound, including cached paths; copying cannot renew it.

`NewMFAPasskeyTOTPCompletionEffect` persists the original projected session only
after real native TOTP completion was recorded in the same protected Work.
The native owner must first authenticate the original assertion, browser and
child, authorize the operation, and take directory/credential/policy fences.
Acquire factor authority before RP mapping locks, matching native passkey
signin/enrollment. Call the effect's `Check` in the original `CheckFeatureCommit`
after audit/outbox waits; an original credential can expire while those wait.
The native passkey MFA challenge leaves its browser issued. At admission,
`RequirePreAuth` fences that exact original record and expiry. During protected
completion, use `ReserveMFAPasskeyPreAuth`, apply the recorded factor/session
effects, then `FinalizeMFAPasskeyPreAuth` in the same Work. These sealed APIs
retain distinct original-passkey and MFA command/policy identities; generic
`ReservePreAuth` cannot substitute one for the other. Late failure rolls back
browser, child, factor and session effects together. The older
`RequireMFAPasskeyConsumedPreAuth` only checks an already-consumed-primary
profile; it cannot admit the issued browser from native MFA signin. No email
recipient or password evidence is invented. This effect is not a login service.

Install `PasskeyMFAMigrationSource` after the actual selected v6-v9 record and
matching credential-continuation constraints, with a permanently allocated
version. The transactional forward suffix validates populated rows and preserves
the existing predicate and records, adding only the closed passkey/TOTP branch.
Upgrade readers before enabling issuance. Existing password and known-empty
passkey profiles retain their separate semantics.

## Prospective passkey-only signup

`PasskeySignupSessionFields` retains a complete initial UV-passkey session in
the original anonymous signup command. `PasskeySignupSession` binds its user
to kernel-owned `registration.user` and its authenticating credential to the
command's credential subject. Initial user/credential/policy/factor/passkey
epochs must be one; deployment epochs remain their original observed values.
No email, password, factor enrollment or recovery assurance is invented.

`NewPasskeySignupEffect` participates only in the exact native signup Work after
the kernel actually creates that prospective account. The owned native adapter
supplies `PasskeySignupSessionAuthority` to lock the current RP/key mapping and
the known-empty factor generation initialized by this same signup. The effect
fences actual kernel and authorization authority, writes the initial session,
family and domain-separated issuance evidence, then stages that exact session's
creation in the original kernel Work. The selected outbox must implement
`PasskeySignupSessionLifecycleContributor` and persist account, credential and
session events atomically; an older account-only adapter denies this profile.
The effect repeats admission in `Check` after downstream effects.
It does not verify WebAuthn, authenticate a pre-auth
cookie, issue a bearer, own pre-auth consumption or replace required lifecycle
persistence. Those remain atomic obligations of the native signup composition.
This storage seam alone does not expose a usable public signup endpoint.

Append `PasskeySignupMigrationSource` to the selected installed session history,
naming its actual issuance-purpose `PreviousConstraint`; it may follow the
passkey-signin suffix or another supported selected predecessor. The validated
old purpose expression and live rows are preserved. The migration runner owns
transactional DDL and bounded lock/statement budgets; install before enabling
the new purpose. Retire readers that cannot decode passkey sessions first.

`Recover` is original coordinator participation, not disclosure permission.
`ReadPasskeySignupIdentity` retains the original user/session/family tuple even
after payload pruning, but returns no bearer, live authority or complete command
outcome. Native recovery must establish the original commit and disclosure
custody; neither method renews freshness or permits reveal-again retries.

## Identified UV-passkey session composition

`PasskeySigninSessionFields` and `PasskeySigninSession` retain the complete
prospective session without bearer or assertion bytes. The native verification
command's `RecordID` is the new session ID, not its separate WebAuthn ceremony
ID, so required session lifecycle/audit effects identify their actual subject.
`NewPasskeySigninEffect` stages that session/family and domain-separated retained
issuance evidence in the passkey owner's existing Work. The owned passkey adapter
must first verify the real opaque assertion and commit its protocol counter,
mapping, risk and required effects atomically. Call `Check` after downstream
effects and `Recover` only through original coordinator recovery.

`NewPasskeySessionService` and `RevokeOneExecutorConfig.Passkey` explicitly select
the same trusted RP namespace and owned `PasskeySessionAuthority`. The port
verifies RP/credential mapping, passkey authority and the exact known-empty MFA
generation. A present factor epoch in this profile is an original lifecycle
fence, not completed secondary MFA; `MFAAuthentication` remains absent. Both
epochs survive issuance, reads and logout. No password fallback or original
epoch refresh is permitted. Positive evidence ends at the earliest contributing
owner deadline, at most20s after its original authoritative read begins.

For a common reader, select `SelectedSessionAdmissionConfig.Passkey` with that
same `PasskeySessionAdmission` alongside the desired password/OTP/magic-link/MFA
profiles. `NewSelectedSessionService` makes one primary token lookup and uses
the stored method and authority dimensions, not caller selection or fallback.
All selected owners must share deployment, policy namespace and audience.
Pass the identical admission to `RevokeOneExecutorConfig.Passkey` for logout.
Passkey-only selection is also supported. Adding this owner changes the selected
cache profile; leaving it absent preserves legacy custody exactly. Selection
does not enable signup, HTTP routes or completed passkey-plus-secondary MFA.

Append `PasskeySigninMigrationSource` after the complete installed session history,
with `PreviousConstraint` naming its actual issuance-purpose constraint and a
new permanently allocated version. PostgreSQL preserves that existing validated
purpose expression and adds only passkey assertion issuance. No other method,
anonymous or device history is required. The transactional change takes an
exclusive table lock and validates populated rows; use the migration runner's
bounded statement/lock budgets. Unknown, missing, already-replaced or
non-purpose constraints fail. Old migration SQL/checksums remain unchanged.
Keep unaware readers out of passkey-serving routes before activation; older
purpose suffixes cannot run afterward. These components alone are not a usable
passkey workflow or permission to supply an application-written authority store.

Native password/OTP self-logout retains the sealed factor method and uses the
MFA owner's `RequireOTPSessionFactor`, including current recipient verification
and original enrollment/account versions. It does not fall back to TOTP or
single-factor admission. Use the matching MFA adapter; existing session records
and migration bytes are unchanged.

## Anonymous creation session effects

`AnonymousSigninSessionFields` freezes the complete initial anonymous session
before command fingerprinting. `AnonymousSigninEffect` consumes only the exact
native anonymous command, actual same-Work kernel creation and original user
epochs. The anonymous owner must separately persist its lifecycle/TTL, admit
action-specific risk and initialize the explicit guest authorization namespace.
The session effect never invents a credential, verified proof, policy permission
or expiry authority. Call `Check` during the owner's final read-only commit
phase; `Recover` inspects retained original issuance evidence without delivering
a bearer or renewing authentication.

Append `AnonymousSigninMigrationSource` last among selected issuance-purpose
extensions. `Predecessor` and optional suffix flags must describe the installed
history exactly. The base-issuance profile requires no OTP/password/MFA methods;
combined profiles preserve every selected older purpose. Wrong predecessor
selection fails rather than adopting another installed constraint. No old
migration bytes or retained digests change. This component alone enables no
anonymous endpoint, lifecycle cleanup, deletion, upgrade or session reader.

## Anonymous self-disposal

`AnonymousSourceSessionFields` and its exact inverse preserve only a complete
existing anonymous source, including unchanged remember/authority/lookup/CSRF;
they do not widen verified-user `OriginalSessionFields` or prove possession.
The workflow must prove the original bearer/CSRF and current primary owners.
`NewAnonymousDisposalEffect` then requires actual kernel disposal in that exact
delete invocation before terminally revoking every anonymous session and family,
including expired active-state siblings. A permanent-method sibling denies the
entire disposal rather than deleting its sessions. The bounded set is atomic:
more than100000 session/family rows fails, not partial success.

Append session `AnonymousDisposalMigrationSource` after installed anonymous
issuance history. Required retained effect evidence belongs here, not a second
workflow journal. Call `Check` in the final same-Work phase and `Recover` only
through the existing coordinator. Recovery inspects original evidence after live
session cleanup, issues no credential and grants no live access. Native anonymous
retention, risk and kernel/lifecycle disposal are separately mandatory.

## Anonymous upgrade session effects

`AnonymousUpgradeSessionFields` binds complete retained guest and prospective
permanent records with domain-separated commitments using the existing session
codec. Keep the target's complete `source-session.*` vocabulary unchanged for
the password proof owner. Three flattened records exceed the shared command
limit; these commitments preserve complete metadata without widening that bound
or accepting arbitrary JSON. The native authenticated preparation must retain
both full records and compare them again in the sole Work. Fields authenticate
nothing and cannot reconstruct a bearer or create a new validity lease.

`NewAnonymousUpgradeEffect` selects only an existing single-factor password
target with no organization, factor, passkey or credential continuation.
`Apply` requires the exact registered typed upgrade contributor, real provisional
capability consumption and kernel guest disposal. It revokes every guest
session/family, then persists one permanent session in a genuinely new family.
The permanent target remains separate from guest `RecordID`; its original source
session, credential/owner epochs and historical authentication remain unchanged.
Guest remember policy is preserved, not copied from another target preference.
Call `Check` after downstream waits; the original earliest deadline is exclusive
and never renewed. The issuer separately controls post-commit credential delivery.

Append `AnonymousUpgradeMigrationSource{AnonymousSignin: installedProfile,
Version: nextVersion}` after both selected anonymous signin and disposal
histories. Its installed profile preserves every optional earlier issuance
purpose without rewriting predecessor SQL or existing evidence. No older purpose
suffix may be installed afterward. `Recover` reconciles retained revocation AND
issuance evidence, even after live session cleanup; mixed evidence remains
unknown and no credential is disclosed. Guest/target bearer/CSRF possession,
fresh action-specific target reauthentication, risk, retention, merge and actual
one-use proof verification/consumption must still be composed by the native
anonymous workflow. This component alone exposes no usable upgrade endpoint.

## Explicit phone/password and confirmed TOTP

`NewMFAPhonePasswordTOTPCompletionEffect` selects only the exact verified-phone
password primary and independent confirmed TOTP. The real native MFA owner must
authenticate the original signed primary/browser, repeat current authority and
record TOTP in the same protected Work. The session effect requires its original
phone browser purpose and verified-phone recipient; the existing email factory
continues rejecting phone recipients. No secondary SMS/recovery fallback or
HTTP route is implicit. Install the selected password/MFA session histories and
the phone primary/continuation forward suffixes through their actual owners.

## Phone SMS-code primary and confirmed TOTP

`NewMFAPhoneOTPTOTPCompletionEffect` selects only an original phone SMS-code
primary (`identity.phone.signin`) followed by confirmed TOTP. In the same
protected Work it rereads the unchanged phone signin browser intent and
requires the verified phone recipient, the original OTP command and the
continuation's primary times. Email, password, magic-link origins and
SMS/recovery factors cannot substitute; other completion effects deny an OTP
primary.

Install `PhoneOTPMFARecordMigrationSource` last in the record-constraint
chain before persisting these sessions (schemas 33/34). Read them with
`NewMFAPhoneOTPSessionService`, which requires the original verified phone and
current confirmed TOTP; single-factor OTP readers never admit them. Revocation
needs the `MFAPhoneOTP` revoke executor profile and carries the factor.
Rotation is intentionally unsupported, as for magic-link MFA sessions: there
is no factor-bound rotation owner for this primary, so it denies.

## Provider-bound One Tap session issuance

Install both steps from `OneTapCallbackSessionMigrationSource` after the
validated session issuance history and before selecting the callback effect.
Construct `NewOneTapCallbackEffect` with the exact Google callback provider and
the existing OAuth single-factor session reader profile.

The native OAuth owner proves the original browser and Google identity and
selects an existing linked account. Freeze the session with
`OneTapCallbackSessionFields`. Run `Apply` after the original one-use capability
has been consumed provisionally in the same transaction, and call
`CheckCurrent` in final admission. Any error must abort that transaction.
The effect does not release credentials; `Recover` only reports whether the
original issuance committed.

## Provider-bound One Tap callback initiation

Use `NewProviderPreAuthIssueExecutor` with the exact provider/client/mode
configured in `session.NewProviderPreAuthIssuer`. The callback profile stores
the original five-minute record atomically with the existing command, audit,
and outbox effects. `ReadProviderPreAuth` returns that exact record only for
the selected provider. It does not verify cookie possession, authenticate a
Google credential, consume the flow, or issue a session. The ordinary read
and normal session flows do not accept this stored profile; legacy bytes and
migrations remain unchanged. Recovery still exposes only command outcomes.

For the distinct keyed Google One Tap start, install both forward steps from
`OneTapStartPreAuthMigrationSource` after ordinary pre-auth evidence history
before enabling the OAuth writer. Put `OneTapStartPreAuthField` into the
prepared command and call `StageOneTapStartPreAuth` with the same final Work
that enlists the callback capability. The field binds the actual original
provider, flow and cookie commitment without carrying the raw cookie.
`RecoverOneTapStartPreAuth` returns only historical evidence to that original
transaction's recovery participant. The live flow may already be retired.
These boundaries do not issue a browser response or create a session.

An explicitly selected `PreAuthProviderRedirect` record uses that same keyed
start, canonical bytea storage and five-minute lifetime. Its exact original
same-origin HTTPS endpoint remains in the record and start commitment.
`ReadProviderPreAuth`, `RequireProviderPreAuth`, `ReserveProviderPreAuth` and
`FinalizeProviderPreAuth` must receive the same selected mode and provider.
They do not substitute a popup or another endpoint; ordinary reads remain
excluded. Existing callback-only issuer/executor constructors do not select
redirects. No additional schema, backfill or recovery authority is required;
the original transaction owns browser consumption and its protected effects.

## Explicit sessionless recovery pre-authentication

`PreAuthIssueExecutorConfig.Purpose` must match the core issuer's explicit
`PreAuthPhonePasswordRecovery` selection. This uses existing pre-auth storage,
issuance evidence, audit/outbox and command recovery, with no session or remember
choice. Existing login bytes and installed SQL remain unchanged; older binaries
reject the new purpose rather than loading it as login. Apply the existing
pre-auth/issuance histories before selection. This is not a phone-reset service:
its owner still must consume the original flow and all required proofs with the
protected credential mutation.

Only the exact native phone-reset completion can reserve/finalize this original
request flow. Its policy ID/version and tenant must remain unchanged, and its
credential-scoped command must retain the full coordinator fingerprint and
generation. Request issuance cannot consume the flow, and ordinary login/email
profiles cannot borrow it. Original cookie, identifier commitment and exclusive
expiry are not rewritten; live native proof/factor/risk checks remain mandatory.

The canonical `PasswordResetEffect` also accepts that exact joint phone-reset
command through the registered password owner. It revokes the complete active
session set with no preservation choice; its retained receipt remains atomic
with the password replacement. Install the session-owned
`PhonePasswordResetMigrationSource` after `PasswordResetMigrationSource` before
selecting phone recovery. The forward suffix preserves existing email-reset
rows and history; neither the effect nor its migration authorizes recovery.

`PasswordSigninSession` restores the same closed session fields from exact
username-signin paired custody. It does not turn a username into a verified
delivery address or supply the native workflow's current admission. Enabling
native username signin also requires its forward issuance-purpose history;
installing this structural mapping does not activate a login route.
`UsernameSigninMigrationSource.Predecessor` selects the exact installed purpose
history. For a v7 verification predecessor, retain its original `MFASignin`
selection: that constraint has both verification-only and MFA-first variants.
The distinct v8 verification-first/MFA successor already includes MFA. No older
purpose migration may be installed after this suffix.

## Registration verification signin

`EmailVerificationSigninEffect` and `EmailVerificationSigninSession` support only
the exact `identity.email.verification-signin` operation. The separately committed
confirmation ID is its retained parent, not the new session ID. Install
`EmailVerificationSigninMigrationSource` at an unused permanent version after
`MagicLinkSigninMigrationSource`; set `MFASignin` only when the MFA issuance
predecessor is already installed. Retain that immutable choice/history; do not
insert an older purpose migration afterward. The forward extension preserves
old rows and enforces one child per tenant/parent. It creates no replay journal.
The native password owner supplies actual original-browser, risk and known-empty
factor admission. Select the email-grant primary reader and matching revoke
profile explicitly; this effect does not enable general magic-link login.

Verification-origin TOTP completion explicitly uses
`NewMFAVerificationTOTPCompletionEffect` with the actual MFA owner, consumed
original signup authority and separately committed verification parent. It
preserves email-possession provenance rather than manufacturing password proof.
For verification-first installations append
`EmailVerificationMFASigninMigrationSource` after the unchanged verification
history; do not replay the older MFA issuance migration. Existing MFA-first
installations retain their original history. The reference graph requires a
permanent explicit lineage selection and composes matching session read/logout.

## Disable custody and disposition

`PasswordActiveTOTPPrimarySource` separately implements `PrepareDisable` and
`RestoreDisable` for exact original cookie/CSRF/session possession. Original
snapshot restore cannot renew freshness or authenticate arbitrary bytes. The
MFA owner authenticates its original signed proof and current factor generation.

`NewMFADisableSessionEffect` admits only `identity.mfa.disable` / `mfa-disable`
and the canonical `factor.removed.v1` transition. It uses the existing bounded
1024-session all-subject disposition, primary/current-authority fences and
historical result evidence. Install `MFADisableSessionMigrationSource` at v3
after v1/v2; no historical SQL or receipt is rewritten. No revoked source or
replacement session is made usable by successful mutation or recovery.

## Native TOTP completion composition

`MFATOTPCompletionEffect` composes the real MFA store's recorded completion
with session, family and retained issuance writes in the coordinator's single
transaction. The native owner must acquire directory, verified-recipient and
authorization fences before locking the factor, verify the unchanged opaque
code, and call `RecordTOTPCompletion` before the effect. A late denial rolls
back factor replay, continuation completion, session creation and child use.
Original primary authentication time and remember policy remain unchanged.

Before factor verification or charging a denial, compare the submitted original
cookie against its retained digest and call `RequireMFAConsumedPreAuth` or
`RequireMFAConsumedPreAuthAttempt` under the exact sealed native owner. These
guards lock the already-consumed flow and its committed primary command, matching
the original fingerprint and generation. The original action remains exactly
magic-link, email-password or username-password signin; none is relabeled as
another origin. They neither consume it again nor
renew its absolute expiry. The attempt guard runs before the shared budget is
charged; the existing coordinator retains wrong-code receipts for retry safety.

Install `MFAMigrationSource` and `MFASigninMigrationSource` after their existing
magic-link predecessors, the selected MFA continuation/TOTP histories, native
preparation histories, and the **complete** selected capability adapter history.
Installing only its first one-use migration is insufficient for original child
issuance and supersession fencing.

The transaction composition is integration-tested with real PostgreSQL, signed
child issuance and encrypted factors. Browser/policy admission and audit sinks
in that test are explicit fixtures. This is not yet a public MFA login service;
native public completion, reference session-reader selection and HTTP wiring
remain unfinished. Do not enable enrolled MFA from this effect alone.

For issued magic-link/TOTP sessions, `NewMFAMagicLinkSessionService` composes
the primary session, directory, authorization and confirmed-factor readers.
Configure `MFAMagicLinkSessionServiceConfig` with the same deployment, policy
namespace and audience used for issuance. The factor reader does not decrypt a
secret or consume another code. Missing/revoked enrollment and changed factor
generation deny; the original primary time remains the freshness origin.
The completed child's expiry is historical, not the issued session's expiry.

This factory has a distinct MFA cache profile. `NewMagicLinkSessionService`
and `NewSingleFactorSessionService` do not admit its records or cached evidence.
Read and copy/promotion paths retain the original earliest-authority deadline;
expired evidence plus failed bounded refresh cannot fall back to stale access.

## Password/TOTP session reads

`NewMFAPasswordSessionService` takes the existing `SessionServiceConfig` with
the password credential profile and explicitly selects completed password/TOTP
records. It requires the original password credential and exact confirmed factor
enrollment to remain active, with current directory and authorization authority.
Single-factor records are rejected; `NewSessionService` still rejects MFA records.
Factor reads do not renew the original at-most-20-second authority deadline.

Install `PasswordMFAMigrationSource` at a new permanent version after
`MFAMigrationSource` in the same session history. It adds schemas11/12 without
rewriting older migrations or records. Upgrade readers first. This is a native
session-reading API, not the still-unfinished password challenge/login service.

`PreviousConstraint` names the record check the history has installed. Leave it
empty, or set `session_record_binding_v6`, directly after `MFAMigrationSource`;
that allocates one version. When passkey MFA or trusted-device records already
replaced the v6 checks, set `session_record_binding_passkey_mfa_v1` or
`session_record_binding_trusted_device_v1` and allocate three consecutive
versions. Expansion adds the password checks without validating the table,
validation runs in its own transaction, and cutover releases the predecessor
checks. Do not write password MFA records until cutover succeeds. Only
`SecurityKeyMFARecordMigrationSource` and `PhoneOTPMFARecordMigrationSource`
can follow the resulting `session_record_binding_password_mfa_v1` checks, so
install trusted-device records before password MFA when a history needs them,
and install security-key MFA after password MFA (the reverse order is
unsupported). Install phone OTP last, after security-key MFA, because the
security-key source does not accept the phone OTP record check.

For a derived session, `NewOriginalPasswordTOTPParentObserver` rechecks the
exact ordinary parent against the same primary. Pass the original actor,
session ID, version and lookup digest from trusted grant storage. Do not
accept these fields as a client credential or return them over HTTP. It
returns only the original read start, conservative validity deadline and
effective parent expiry. It rejects single-factor and non-TOTP records,
does not require or reveal the original bearer, and never caches authority.
Check it again for every derived-session use.

## MFA record clock lead

TOTP, recovery-code and security-key completion stamp the factor's
`VerifiedAt` on database time, while a password, passkey or OAuth primary
proof and the continuation deadline that bounds the factor carry
application-clock stamps. The Go owners admit those up to
`identity.MaximumStampLead` (5 seconds) ahead of `VerifiedAt`.
`MFAClockLeadMigrationSource` makes the session record CHECK agree: it
replaces the installed record CHECK with the identical predicate in which
`Proof.IssuedAt <= MFA.VerifiedAt` becomes `<= VerifiedAt + 5 seconds` and
`MFA.ValidUntil <= VerifiedAt + 5 minutes` becomes `+ 5 minutes 5 seconds`.
The security-key branches compare those pairs as nanosecond text; the
replacement compares them as timestamptz, so PostgreSQL may admit up to one
microsecond past the Go bound, and the Go owners stay the exact authority.
Until it is installed, such a record fails its INSERT or UPDATE with SQLSTATE
23514.

Install order, enforced when the expansion runs:

1. The record history through `MFAOTPRecordMigrationSource` (binding v9).
2. Either `OAuthMFAMigrationSource` as the last record source, after any other
   record sources the deployment uses; or, without OAuth MFA, nothing after
   v9 except `PasskeyMFAMigrationSource` and `TrustedDeviceRecordMigrationSource`
   in their own supported order, so the last record check is
   `session_record_binding_v9`, `_passkey_mfa_v1` or `_trusted_device_v1`.
3. `MFAClockLeadMigrationSource` at three consecutive permanent versions.

The expansion refuses with SQLSTATE 55000 unless exactly one record and one
continuation CHECK are installed, they are one of those validated pairs, and
the record CHECK contains the v9 branch. Security-key, phone OTP,
organization MFA password and staged password MFA records therefore need
OAuth MFA installed before the clock lead. It then runs in three stages:

1. **Expand** adds `session_record_binding_clock_lead_v1` and the guard
   `session_record_binding_clock_lead_guard_v1` (`CHECK (true)`) NOT VALID
   beside the predecessor. It holds ACCESS EXCLUSIVE only to add them and
   scans no rows.
2. **Validate** scans existing rows under SHARE UPDATE EXCLUSIVE, so ordinary
   reads and writes continue.
3. **Cutover** drops the predecessor record check and renames its
   continuation check to `session_credential_continuation_clock_lead_v1`,
   under a brief ACCESS EXCLUSIVE lock.

Each stage waits at most two seconds for its lock and is safe to rerun.
Stored rows and the continuation predicate are unchanged, and there is no
down migration. `RequireOAuthMFASessionSchema` accepts the clock-lead pair
when the clock lead followed OAuth MFA.

No existing record source can follow the clock lead: each names a
predecessor check that the clock lead drops or renames, so it fails closed
with its existing error and leaves the installed checks unchanged. The
passkey-MFA, trusted-device and staged password-MFA sources refuse with
SQLSTATE 55000 (predecessor mismatch), the security-key, phone OTP and
organization MFA password sources with P0002 (no predecessor row), and the
fixed v7, v8 and v9 sources with 42704 (predecessor constraint missing).
Their SQL cannot gain a clearer message: applied migrations are bound to their
checksums, so changing it would fail every existing history with a checksum
mismatch.

`OAuthMFAMigrationSource` installed after the clock lead fails closed with
its existing error ("predecessor constraints missing, ambiguous or already
expanded", SQLSTATE 55000): the guard is a second record-binding check. A
schema whose clock-lead clauses sit under another name, or whose clock-lead
record and continuation checks are not both present, is refused at startup
with a ForbiddenError joined with `ErrMFAClockLeadReplaced`. A clock lead stopped
before its cutover is refused with a ForbiddenError joined with
`ErrMFAClockLeadIncomplete` instead; rerun the migration to finish it.

At startup, call `RequireMFAClockLeadSessionSchema` for every schema that
installs the clock lead, and `RequireOAuthMFASessionSchema` for every schema
that installs OAuth MFA, before or without the clock lead.

A record source written later must accept
`session_record_binding_clock_lead_v1` and
`session_credential_continuation_clock_lead_v1` as its predecessors, keep the
guard and keep both names: add its replacements NOT VALID under temporary names, validate
them, then drop the predecessors and rename the replacements back. These are
the only predecessors such a source needs to recognise.

## Atomic magic-link session effects

Install `MagicLinkSigninMigrationSource` at a new permanent version after
`PasswordSignupMigrationSource`, preserving the existing issuance history.
`MagicLinkSigninSessionFields` freezes the complete initial session into the
native owner's command before fingerprinting. `MagicLinkSigninSession` restores
that exact anonymous consume profile without selecting a user in command scope.

Configure `NewMagicLinkSigninEffect` with the trusted primary schema, bounded
duration and `MagicLinkAdmissionConfig`. The exact registered
`identity.magiclink` native owner calls `Apply` within its consuming Work, after
the real capability participant provisionally consumes the original grant.
Session/family writes, pre-auth consumption and retained method-specific
evidence share that transaction; a later denial rolls them back. Original
grant expiry, verified email versions and current account/authorization
authority are checked without renewing authentication time.

The native owner must authenticate the original signed grant/issuance, cookie
possession and full callback/remember intent, enforce current factor/risk policy,
and repeat final temporal admission in `CheckFeatureCommit`. Propagate every
error to abort; disclose no session bearer before reconciled commitment.
`Recover` examines retained evidence even after session payload cleanup but
grants no current access or permission to recover a bearer. These public adapter
seams are not a complete passwordless workflow or HTTP endpoint.

## Magic-link session records and primary reads

Install `MagicLinkMigrationSource` at a new permanent version after
`CredentialContinuationMigrationSource` in the same schema/history. It admits
schemas 7/8 without rewriting existing records or earlier SQL/checksums.
Upgrade readers and writers before enabling the profile: old readers reject
it. Never reinterpret magic-link metadata as OTP or a persistent password.

`NewMagicLinkSessionService` explicitly selects native magic-link reads using
`MagicLinkSessionServiceConfig`. Configure the exact global authority, user
policy namespace, audience and bounded validation/key profile. The borrowed
primary pool remains caller-owned. Reads require the original verified email,
identifier/verification versions and every current authority dimension; blocking,
revocation or a security epoch change denies. Positive evidence expires within
20 seconds of read start and cache copies cannot renew it. This reader does not
authenticate a link or implement atomic issuance; native magic-link consumption
and selected reference composition remain under development.

All native factories select a closed authentication method and bind their
schema, global authority, policy namespace and remaining selected admission
configuration into encrypted-cache context. Another method or selected profile
cannot borrow a warm positive, even with shared wrapping/lookup keys. Earlier
unbound cache entries miss and refresh from primary; stored session records do
not change. Distinct physical databases must use distinct explicit encrypted
cache issuer/environment/deployment contexts.

## Original-signin hash upgrades

`PasswordSigninEffect.PrepareHashUpgrade` admits the frozen prospective
session's directory before reserving exclusive predecessor user/credential
locks through the kernel. Call it in the registered password owner's original
Apply invocation, before shared recipient/credential or password-material
locks. Freeze the kernel-owned predecessor fields and successor-bound signed
proof/session into that same original paired command before fingerprinting.
Native password comparison, original cookie/risk/policy verification and
bounded replacement generation happen before opening Work.

After preparation, the native owner performs material CAS and the kernel's
`ApplyPasswordHashUpgrade` in that Work. `ApplyHashUpgrade` obtains the actual
successor directly from Work and compares the prospective credential reference
and independent security epochs before staging the unchanged session/pre-auth
effects. Both `ApplyHashUpgrade` and direct `Apply` enforce exact original
command custody through the kernel before reading the session payload. A
reconstructed or substituted command poisons Work, even if its binding and
successor epochs match; ignoring that denial cannot commit an earlier upgrade.
It accepts no caller-created successor recipient. Original observation
and authentication times are not renewed; previous credential-bound sessions
are not silently preserved. Propagate every error to coordinator abort.

These are provisional transactional effects, not a credential verifier,
token delivery path or separate password-change command. The native owner must
use its exact original command and repeat final temporal/risk admission.
Recovery keeps its original retained-command semantics without recreating a
bearer. Existing original-command non-upgrade behavior, `Recover`, mapping and
migration history remain unchanged. Full native signin hash-upgrade composition is a
separate consuming implementation, not provided by this seam alone.

## Password-signin session mapping

`PasswordSigninSessionFields(record)` freezes the complete prospective session
into the closed `session.result.*` vocabulary. Include these fields in the
password owner's native command before fingerprinting and reservation, then
bind that exact paired command to the prepared password issuer.
`PasswordSigninSession(command)` restores only that paired profile, including
the actual selected tenant/user without changing anonymous command scope.

The initial profile supports single-factor password authentication, initial
session version one, original remember policy and optional synchronizer state.
Organization, factor, passkey, OTP and credential-continuation profiles deny.
Missing, unknown, wrongly typed or noncanonical owned fields deny. Returned
fields are caller-owned copies; raw password, pre-auth cookie and session bearer
are not scalar fields. Other command fields remain the password owner's duty.

This is structural mapping, not proof of successful password comparison,
pre-auth possession, current owner state or commitment. The native password
owner must compare the selected credential and enforce current policy in the
same transaction as pre-auth/risk consumption, signed original authentication,
session/family issuance and audit/outbox. That atomic consuming composition is
still under development; this mapping alone does not enable login or recovery.

## Continued password-session records

Install `CredentialContinuationMigrationSource{Schema: "session_store",
Version: allocatedVersion}` after `OTPMigrationSource`, using the same migration
runner and a permanent version. It validates populated rows transactionally and
changes no existing payload, receipt or applied migration. Upgrade all relevant
readers and writers before enabling continuation: older binaries reject the new
schemas 5/6, while schemas 1–4 retain their original representation.

Durable records and native command mappings preserve the original password
authentication independently of `EffectiveCredentialVersion()`. Current admission
uses that effective credential reference and the continued credential-authority
epoch; it does not advance user authority or refresh login time, lifetime,
remember policy or freshness. Rotation, metadata updates and revoking other
sessions preserve this linkage. Neither stored metadata nor reconstruction
certifies that a password change committed or substitutes for current owner checks.
Fresh credential-proof issuance rejects continuation, including direct scalar
commands: an old unused login proof cannot select a newer effective credential
version by supplying continuation metadata.

The native session effect below stages selective continuation in the original
password transaction. Its consuming public password service is not yet wired.
Do not implement this with a separate application transaction or refresh a stale
session from current authority.

`PasswordChangeSessionFields(original, disposition, maximum)` freezes that
selection alongside `CredentialReplacementFields` before command reservation.
Choose `PasswordChangePreserveSessions`, `PasswordChangeRevokeOtherSessions`,
or `PasswordChangeRevokeAllSessions` explicitly; zero is invalid. The whole-set
bound is 1–100000 active-state rows, including stale/expired rows, not a page size.
This initial profile admits only single-factor password sources without selected
organization, factor or passkey dimensions. Mapping owns its returned fields and
preserves historical authentication, effective credential linkage, remember and
CSRF custody. It performs no SQL and cannot authorize or complete session effects.
The consuming password-service integration is still pending.

## Native password-change session effect

### Password reset is distinct

`NewPasswordResetEffect(sessionConfig)` is lent the exact native
`CredentialResetContributor` and its original `Work`; it accepts no pool or
authenticated source session. Install `PasswordResetMigrationSource` after
kernel `CredentialResetMigrationSource` and the session history. It terminally
revokes every active-state row for the tenant/user, including expired and
other-method records. The whole-set limit is 100000, with locked keyset pages of
16; overflow aborts all effects. An empty set is valid. No session is preserved
or issued. Original effect evidence is retained with command history, separately
from disposable session payloads, and `Recover` reveals no bearer.

The reset owner still must authenticate original issuer custody, current
account/identifier/factor authority, risk/HIBP and one-use consumption. Propagate
every error to the existing coordinator. This effect is not a public reset
endpoint; that complete native workflow remains in development.

### Authenticated password change

Install `PasswordChangeMigrationSource` at a permanently allocated version after
the credential-continuation and kernel credential-replacement histories. It adds
command-linked retained session evidence without changing prior migration bytes
or live records. Retain this evidence with command tombstones; session payload
cleanup must not delete it. The existing owner-order index supports the bounded
selection; no new coordinator, journal, background worker or index is introduced.

Construct `NewPasswordChangeEffect(sessionConfig, passwordAdmissionProfile)` at
trusted composition. The exact registered password contributor calls
`effect.Apply(ctx, originalWork, itself, originalCommand)` during its native
feature invocation, before the kernel advances credential epochs. Its constructor
accepts no pool, coordinator or application-written store. The password owner must
verify bearer possession, fresh credential-specific reauthentication, HIBP/reuse
and one-use proof consumption in this same transaction. Propagate every error so
the coordinator aborts; the returned receipt is provisional, not commit evidence.

The effect compares current directory, user, identifier, credential and policy
authority, locks the source/family, and selects all active-state rows for the exact
tenant/user in bytewise keyset pages of 16. The original whole-set cap includes
expired and stale rows; exceeding it rolls back all staged changes. Preservation
continues supported current password rows without changing their session version,
historical authentication, lifetime, activity, remember, lookup or CSRF state.
Stale/expired/family-denied supported rows are revoked, never promoted. Already
revoked rows remain unchanged. Preservation of a different credential or optional
organization/factor/passkey profile denies until those real owners are composed;
revoke-other/all may terminally revoke them without granting authority.

The password owner's `RecoverParticipant` calls
`effect.Recover(ctx, originalRecoveryWork, itself)` and reconciles that result with
its other retained effects. Only the original coordinator can conclude the whole
command outcome. Recovery uses original binding, selection, predecessor, source
and ordered-result commitments rather than live payloads or present authority.
Absent effects support negative recovery only through that coordinator; corrupt
evidence or missing infrastructure remains unknown. It neither authenticates
current access nor reveals a replacement session or bearer.

## Original-session admission mapping

Native feature adapters use `OriginalSessionFields(original)` to bind the
complete original session into their command's `source-session.*` fields.
Select only that namespace and pass it to
`OriginalSessionFromFields(tenant, user, fields)` during execution. Each native
feature must exhaustively validate its other fields; this mapper does not
validate an entire foreign command. Field order is irrelevant, but missing,
duplicate, unknown and noncanonical tagged-union values deny.

Credential and OTP authentication retain distinct complete historical
metadata. Remember policy, exact times/versions, lookup commitment, every
authority dimension and optional CSRF state round-trip through the existing
session-owned codec. Anonymous sessions use a different admission profile and
are rejected. Returned slices are owned copies; these correlated projections
must not be logged or exposed as transport credentials.

Mapping is not authentication or authorization. Native workflows must prove
the separate submitted bearer, compare every current authority under the
original coordinator transaction, and call `RequireSession` with the same
frozen record. Do not replace the record with a newer observation, refresh its
timestamps or accept its metadata as a reauthentication proof.

## Retained sign-in identity

`Repository.ReadPasswordSigninIdentity(ctx, originalBinding)` provides trusted
primary inspection of the original password-signin user/session/family IDs.
It validates the complete original binding and password-specific commitment;
it does not depend on a live session payload. Anonymous commands retain their
original anonymous scope, with the selected user returned separately. Missing
evidence returns `ErrRecordAbsent`; corrupt evidence returns `ErrInvalidRecord`.
The native password workflow must authenticate original cookie possession,
authorize historical disclosure and obtain the sole coordinator's outcome
before exposing these IDs. Inspection alone cannot authenticate, recover a
command, recreate a session or issue credentials. Earlier deadlines win, and
errors and implicit formatting/serialization reveal no retained identity.

`Repository.ReadOTPSigninIdentity(ctx, originalBinding)` reads the original
user/session/family tuple from existing retained issuance evidence. It works
after live payload cleanup, including anonymous flows whose command user is
empty. Every binding field and the original record commitment must match.
Missing evidence returns `ErrRecordAbsent`; corrupt evidence returns
`ErrInvalidRecord`; operational failures are redacted typed identity errors.

This is trusted structural inspection like `Get`, not a public endpoint or
authentication/recovery authority. The native OTP service must first authenticate
original possession, authorize historical disclosure and reconcile the original
consuming command. The tuple contains no bearer, digest or partial session and
cannot enable credential redelivery. Formatting is redacted; implicit JSON/text
export is refused. No new schema or recovery journal is introduced.

## OTP sign-in command mapping

The native OTP owner includes `OTPSigninSessionFields(originalSession)` alongside
its own closed fields before fingerprinting and reserving the consuming command.
`OTPSigninSession(command)` decodes the session-owned `session.result.*` fields
for the exact record-free v1 `identity.otp.signin` operation. Unknown, missing,
wrong-kind or noncanonical owned scalars deny. Other fields must be exhaustively
validated by the OTP owner; this decoder does not validate its entire command.

The mapping retains the selected user independently of an anonymous command's
flow scope, exact nanosecond times and uint64 versions, original remember policy,
the full authority vector and optional synchronizer digest. It contains no raw
code or bearer and grants no authentication, consumption or issuance authority.
Existing proof-based issue/revocation command mappings remain unchanged. Public
sign-in/recovery is still being implemented;
applications must not bridge them with separate transactions or custom stores.

## Native consuming OTP session effect

`NewOTPSigninEffect(Config{...}, OTPAdmissionConfig{...})` creates the immutable
session-owned effect used by the native OTP feature. It performs no IO and owns
no pool or coordinator. Install `OTPIssueMigrationSource{Schema: "session_store",
Version: allocatedVersion}` after the existing issuance and OTP record histories
before enabling this profile. The forward migration extends the purpose
constraint under the migration runner's table lock; old rows and digests remain
unchanged. Allocate a permanent version; do not rewrite applied history.

The registered OTP feature must lend its exact consuming `Work`, original
command and original verified recipient to `Apply`. The OTP owner exhaustively
validates Send/pre-auth/remember custody and finalizes those owners in the same
transaction. The effect checks the checked consuming scope, original authority,
current directory/recipient/authorization, session/family state and database-time
expiry after downstream waits. The complete session, family and issuance
evidence are provisional until the sole coordinator commits; propagate every
error so it aborts. Never register another session command or independently
commit a session. Unsupported organization/factor/passkey profiles deny.

`Recover` accepts only the owning feature's original sealed `RecoveryWork`.
It verifies retained command and selected user/session/family/record commitments
even after live session payload deletion. It returns participant evidence only,
not a session, bearer, current authentication or disclosure permission. Missing
evidence is not a public rollback decision: the coordinator must reconcile all
participants. The native public OTP service remains responsible for code-free,
currently authorized outcome/session-identity recovery; that composition is not
yet available. Applications must not supply that orchestration themselves.

## Explicit OTP session authentication

`NewOTPSessionService(pool, OTPSessionServiceConfig{...})` selects the owned
primary reader for single-factor email/phone OTP sessions. Configure the trusted
deployment, authorization namespace and audience through `OTPAdmissionConfig`;
repository and validation budgets/keys retain `NewSessionService` semantics.
Apply directory, user security, identifier, authorization and OTP-capable session
migrations first, including `OTPMigrationSource` after the installed CSRF history.
The borrowed primary pool remains caller-owned. Construction performs no IO.

The reader checks the exact original verified identifier and verification
versions, active user/directory, all three user security epochs, authorization
epoch and session/family state. It reuses the identity owner's bounded identifier
and recipient queries, requiring the session's actual user, not an address-only
lookup or fabricated password credential. Removing/reassigning the identifier,
blocking the user, changing any authority or revoking the session denies use.
The 128-identifier limit fails closed on incomplete projections. Database failures
never become positive fallback or suppressed successful authentication.

Positive evidence expires within20 seconds of the original read beginning;
later owner reads and response delay cannot restart it. Original OTP continuation
expiry is historical provenance: it does not expire an already issued live
session or renew its authentication time. Organization, MFA and passkey profiles
remain explicitly unsupported. The existing factory stays proof-only; selecting
the OTP factory does not implicitly enable proof credentials or a combined
multi-method deployment profile.

This is authoritative reader composition, not OTP issuance. Public atomic
consumption/Signin and code-free recovery of
original outcome/session identity remain pending. Applications must not fill
those gaps with their own stores or separate transactions.

## Owned cookie logout

Use `NewCookieRevokeOneExecutor(pool, configuration, eligibleCSRFKeys)` with
the exact owned primary `SessionService`. Pass that executor to the existing
`session.NewSignOutService`, then select `session.NewCookieSignOutService`
with the same eligible dedicated keys. Construction performs no IO, copies
mutable configuration and accepts no application store or transaction callback.
Apply the existing kernel/authorization/session/revocation/audit/outbox histories,
including `CSRFMigrationSource`, before selecting this profile.

The strict executor checks original opaque caller custody and selects only the
state-named trusted key. It carries the token in an invocation-private native
participant, never a shared request map, context payload or durable command
field. The command retains only a strict-profile discriminator and the existing
digest-only session projection. Within the original coordinator invocation,
ordered source/target write fences precede `RequireCSRF`, then mutation, audit
and lifecycle commit atomically. Failure audits are retained on denied commands;
successful revocation/lifecycle effects roll back. Original primary deadlines
are not refreshed. Concurrent calls do not share ephemeral token custody.

`ExecuteRevokeOneWithCSRF` is the explicit strict dispatch. Direct
`ExecuteRevokeOne` on this strict executor always denies. The existing
`NewRevokeOneExecutor` remains available for trusted direct calls and rejects
CSRF-bearing requests before reservation rather than silently downgrading them.
Historical recovery returns only the original outcome under current access
policy; it cannot issue a credential, renew authority or authorize execution.

HTTP must still enforce trusted origin, canonical cookie extraction and one
CSRF channel before invoking the strict service. These endpoint/browser
boundaries and full release qualification remain unfinished.

## Transactional synchronizer-token admission

`RequireCSRF` composes the core token/key check with `RequireSession` on the
borrowed original primary transaction. It compares the complete frozen record,
locks the active session/family until transaction closure, and checks database
time after locking. Legacy tokenless state cannot bypass token protection.
The helper creates no transaction, validity lease or authorization decision.

Trusted native participants must abort or poison the owner transaction on every
error, preserve directory/credential/policy checks, and recheck temporal validity
at their existing terminal boundary. Acquire any session write fence before
admission; do not upgrade shared locks afterwards. Never call through a replica,
cache or autocommit pool. HTTP token-channel/origin checks, pre-auth one-time
state and integration into protected native executors remain required separately.

## Trusted-device record storage

Upgrade readers to understand profiles 21 and 22 before adding the optional
`TrustedDeviceRecordMigrationSource`. Select the record constraint already
installed and allocate three consecutive versions in the same migration
history. Expansion adds the new checks without validating the table,
validation runs in its own transaction, and cutover releases the old checks.
Do not enable a writer until cutover succeeds. Existing rows are not rewritten.
This migration does not enable trusted-device sign-in or confer fresh-factor
assurance.

## OTP authentication storage

Apply `OTPMigrationSource{Schema: "session_store", Version: allocatedVersion}`
after `CSRFMigrationSource`, in the same owned migration history, before writing
OTP sessions. Upgrade all relevant readers and writers first: older binaries
fail closed on the new schema-3 (OTP) and schema-4 (OTP plus CSRF) records.
The migration validates populated rows transactionally without rewriting
historical schema-1/2 payloads or recovery hashes. It has no destructive down SQL.
Constraint replacement takes an exclusive table lock and validates all stored
rows. Use the migration runner's bounded context and an appropriate maintenance
window for a large installation; local fixture success is not production-scale
lock-duration evidence. A failed or canceled migration rolls back both changes.

Durable reconstruction retains the original Send/sign-in, challenge/attempt,
identifier/verification versions, authentication time and continuation expiry.
It also preserves Remember, the complete authority vector and any synchronizer
binding. The continuation expiry is historical, not the session expiry or a
renewable authoritative validity lease. Reconstruction cannot authenticate an
OTP, manufacture a proof or grant permission. Native OTP session issuance and
the opt-in primary authentication reader remain separate implementation work;
installing this migration does not enable them.

## Synchronizer CSRF storage

Apply `CSRFMigrationSource{Schema: "session_store", Version: allocatedVersion}`
after the base session migration through the existing migrations Runner. It
extends the record constraint in place without changing historical migration
checksums, tokenless record bytes or retained command identities. Upgrade all
relevant readers/writers before opting into native CSRF issuance: old binaries
can still handle tokenless schema-1 records but reject CSRF-bearing schema-2
records. Rollback requires disabling new issuance, not dropping state.

Stored records and closed native command projections preserve the separate
`Session.CSRFState()` alongside the original `Session.Bindings()`. Rotation
preserves exact source/successor state; bearer rotation and version-changing
metadata invalidation clear it according to the core lifecycle. Retained
digest-only history is not current authorization. `RequireSession` fences and
compares the complete active primary record, including this state; it does not
validate a browser CSRF token or its Origin. Protected-work token enforcement,
OTP custody and HTTP composition remain in development. Do not substitute a
cached structural token check for those missing boundaries.

## Original-session admission expectations

`IdentifierAdmissionConfig.Validate` checks the configured owner profile.
`OriginalSessionAdmission` derives exact directory, credential and user
authorization expectations from a frozen session and command binding. It
preserves original keys and epochs, rejects unsupported optional authority
dimensions and performs no IO. It neither authenticates a bearer nor grants
permission. Native participants must separately authenticate possession, use
primary `RequireSession` checks, and recheck original freshness after waits.

`OriginalDeviceGrantAdmission` selects the exact native-device-v1 password
profile for client-authenticated token polling. It derives those same original
human owner expectations without modifying the client command's actor or
anonymous flow. Original credential continuation and authentication times remain
unchanged. The native owner must bind and match the complete original source to
its locked approved grant, require current directory and session authority and
the kernel's `RequireOAuthDeviceGrantSource`, then check client/consent and every
original deadline. The pure mapping does not authenticate the human or client,
grant consent/permission, or support other authentication profiles implicitly.

`OriginalMFAPasswordSessionAdmission` is the explicit password/MFA counterpart.
It preserves the password-primary linkage and factor authority scope; it does
not turn MFA provenance into a single-factor record. Consumers must additionally
fence the original session's factor ID, enrollment and account-wide generation
through the actual factor owner, even if a fresh action proof uses another
factor. It performs no IO and grants no authentication or mutation permission.

### Canonical pre-auth state

An optional original `PreAuthIntent.IdentifierBinding` commitment is retained in
the canonical record and initiation command. Zero preserves existing storage and
command bytes; bound flows add one exact 32-byte field. Older binaries reject
the extended record instead of dropping its binding. Deploy compatible readers
before enabling bound flows, and retain the selected workflow's identifier-key
profile for their lifetime. No migration or alternate journal is required.
The consuming workflow must compare the original commitment before password work;
this adapter preserves custody, not canonicalization or credential authority.

Install `PreAuthMigrationSource` after the base session schema in the single
migration history. It adds a separate canonical private `bytea` record and
digest index, retaining the complete original flow binding and nanosecond UTC
timeline. No raw cookie or credential proof is stored. Existing session rows,
positional inserts and migration checksums are unchanged.

`InsertPreAuth`, `RequirePreAuth`, `ReservePreAuth` and `FinalizePreAuth` are
bounded native participant operations on the **original primary transaction**,
not public endpoints or a new command engine. The owning platform participant
must derive `PreAuthUse` from its live sealed coordinator handle, fence current
policy/scope and abort or poison the unit on every error. Never pass autocommit
pools, replicas, client-supplied custody or consumer-written workflow callbacks.
The borrowed query/write shape also accepts generation-bound `WorkRows`.

Admission locks and compares the exact private record, indexed scope/version,
cookie commitment and original exclusive expiry; primary time is sampled after
locking. Reservation has one winner and binds exact command/fingerprint/
generation. Finalization checks that owner and original deadline again, then
consumes in the same transaction as protected session/link effects. Rollback
leaves both effects uncommitted. Terminal replay denies; receipt replay belongs
to the sole kernel journal, not these operations. No path automatically releases
reserved state or renews its validity after timeout, retry or connection loss.

`ReadPreAuth` restores the exact original record and checks its physical indexes;
it does not authenticate a flow or admit expired, reserved or terminal state.
`RequireReservedPreAuth` locks and checks the exact reserved owner for apply.
`RebindPreAuth` changes only the generation from an exact predecessor to its
immediate successor, using the coordinator's live sealed takeover invocation.
Neither elapsed time nor connection failure authorizes transfer. The original
deadline still applies, and rollback restores predecessor ownership. These
operations must use the same borrowed primary transaction as other participants.

These native operations do not authenticate a user, expose a cookie or constitute
complete usable initiation. Owned issuance/recovery, proven-noncommit reservation
coordination and OTP/other workflow registration remain under development.
The internal initiation command vocabulary freezes every original record field
as closed typed scalars, including nanosecond UTC times and resolved remember
policy. It binds the anonymous-flow namespace separately from the service actor
and rejects inconsistent command/record scope. Structural decoding does not
authenticate the actor, authorize initiation or persist/recover a command.

Compose `NewPreAuthIssueExecutor` with a borrowed PRIMARY pool, current service
authorization, bounded clock/coordinator configuration and one exact trusted
action/origin/callback/policy profile. Empty callback explicitly disables
redirection. Actor identity is fixed at configuration, not selected by a request.
`session.PreAuthIssueCommand` carries the server-prepared original flow and stable
command identity; the adapter alias retains the same storage-neutral value.
Never decode it directly from HTTP input or provide a consumer-written store.

Install `PreAuthIssueMigrationSource` at a later permanent history slot after
the kernel and initial pre-auth migration. It creates retained native effect
evidence, not another journal; it has no live-flow FK and a permanent per-tenant
flow-ID uniqueness fence. Retain that evidence with the original command
history. Payload retirement cannot prove rollback or permit ID resurrection.
Existing rows and applied migration checksums stay unchanged; no down migration
or automatic evidence pruning is provided.

`ExecutePreAuthIssue` applies current configured service policy before reserving
the exact original command. Original flow, native evidence, audit, lifecycle and
receipt commit together. Primary locked time rejects expired originals. Exact
replay returns historical metadata without reissuing; changed intent conflicts.
`ExecutePreAuthIssuance` runs that same owned path and additionally returns
`session.PreAuthIssueExecution`: only the acquired coordinator reservation
clears `Replayed`. Pending observations, conflict, terminal replay and
pre-reservation failure cannot claim original execution. Concurrent identical
commands have one newly committed result, even when other callers observe the
same historical committed receipt. This metadata contains no cookie and alone
is not delivery authority; core issuance must validate the exact receipt,
original expiry and error/cancellation before revealing a credential.
`RecoverPreAuthIssue` observes/reconciles complete original anonymous-flow scope
under current configured service policy, without a cookie, new reservation or
lease renewal. Unknown requires recovery, not a new command. Detached kernel
cleanup retains its own bounded budget and may outlive the caller deadline.
These native methods do not generate entropy or deliver cookies. Compose them
with `session.NewPreAuthIssuer` to own original ID/nonce/cookie preparation and
commit-gated reveal-once delivery metadata. Use matching trusted profile and a
dedicated retained flow key; pass the resolved final-session remember choice
unchanged. Core cookies stay within original 1..10-minute flow TTL for both
choices. Restart recovery returns only exact command outcome, never a credential
or caller-reconstructed flow payload. Native OTP continuation registration and
complete browser login remain pending.
Retain original digest keys and terminal records until the owned retention and
recovery policies authorize retirement; no cleanup/down migration is provided.

Install `PreAuthReleaseMigrationSource` in a later allocated history slot after
`PreAuthMigrationSource`. This forward transactional constraint replacement adds
distinct `released` terminal state, scans existing rows and requires a bounded
maintenance window. Existing issued, reserved and consumed rows stay unchanged.
Never rewrite the applied initial migration or renumber either history slot.

`ReleasePreAuth` accepts only the registered owner's live sealed
`identitypostgres.OTPReleaseWork`. The existing coordinator supplies rollback
or unanimous primary noncommit authority; neither scalar custody nor timeout
does. Release preserves the original record and terminalizes the exact previous
reservation, even after original flow expiry. It permits the unchanged rollback
generation or coordinator's immediate recovery successor only. It does not
reissue/reactivate a flow, reveal a cookie, authenticate a user or register a
native OTP workflow. The callback must abort on any error and cannot retain its
handle. Receipt replay and ambiguity remain the sole coordinator's responsibility.

### Owned self-session device labels

Install `UpdateMigrationSource{Schema: "session_store", Version: allocatedSlot}`
after the existing kernel/session migrations, through the single migration
runner. This additive install creates separate metadata/evidence tables;
existing positional session inserts and the closed session codec stay unchanged.
Listing also requires this migration. The transactional install needs an
explicit deployment window; never renumber an applied migration.

Compose `NewUpdateExecutor(pool, UpdateExecutorConfig{Execution: nativeConfig,
Sessions: authenticatingReader})` with `session.NewSessionUpdater`. The exact
reader must have authenticated the original cookie/bearer. Prepare selects
that session's exact current version and a label of at most128 UTF-8 bytes
without control runes; empty clears it. A label is untrusted display text,
not device trust, a credential, a factor or authorization. Escape it at rendering.

Native execution checks current policy and every supported primary owner,
locks the source, and commits label plus session/vector version, audit,
lifecycle and receipt in the existing kernel transaction. It preserves bearer,
activity, authentication, remember choice and all other authority. Exact retry
observes the historical successor without applying again; changed intent
conflicts. Original admission's exclusive deadline bounds the entire mutation.
Errors never return apparent successful display metadata; commit ambiguity
requires recovery rather than guessing rollback or issuing a different command.

`RecoverUpdate` retains original request custody; `RecoverUpdateCommand`
supports process restart with the complete safe original scope and a trusted
current caller. Both observe historical outcomes under current access policy,
never return a label/session, renew authentication, mutate metadata or reserve
missing commands. Terminal evidence survives payload deletion and retains only
the label digest; current label plaintext cascades with session deletion.
Retained session records share the existing command-evidence retention policy;
they are not a current authorization source or a second journal. General
privacy retention/anonymization and remaining session profiles are still pending.

Pool, reader, authorization and clock dependencies are borrowed, immutable and
must remain alive until calls finish. Use PRIMARY only. Calls are concurrency
safe, use bounded contexts and start no goroutines; detached kernel cleanup
retains its documented independent bounded budget. HTTP routing, origin/CSRF
policy and request key parsing belong to the explicit HTTP composition.

### Owned source-bound rotation

For one application admitting both completed password/TOTP and single-factor
verified-email OTP sessions, select
`NewPasswordTOTPAndOTPRotationExecutor(pool, config, otpProfile)`. Its password
primary and OTP profile must share the deployment, policy namespace and audience
of the exact primary reader. It reuses each original method's current-owner
fences and the existing TOTP final check in one native Work; neither method can
borrow the other's proof or renew authentication, remember choice or absolute
expiry. Ordinary password rotation remains available. Phone OTP, magic-link,
passkey, secondary OTP and recovery remain unselected. The default and the
individual-method constructors are unchanged. See the
[Reference consumer walkthrough](../../reference/session_refresh_unified.md)
for the fixed opt-in HTTP composition.

For verified-email single-factor magic-link sessions, explicitly select
`NewMagicLinkRotationExecutor(pool, config, magicLinkProfile)` with the matching
`NewMagicLinkSessionService` reader. The configured deployment, authority
namespace and audience must match. This preserves the original magic-link
authentication, verified email and current security epochs, remember choice,
and absolute expiry. A successful rotation retires the old opaque credential
and replaces CSRF custody; an exact retry or recovery does not reveal either
secret again. The standard constructor keeps its original supported profiles.
This selection adds no HTTP route and does not enable MFA rotation.

For verified-email single-factor OTP sessions, explicitly select
`NewOTPRotationExecutor(pool, config, otpProfile)` with the matching
`NewOTPSessionService` reader. The deployment, authority namespace and audience
must match. Native rotation checks the original verified email and current
authority, preserves OTP authentication and absolute session expiry, and
retires the old credential and CSRF only when the successor commits. An exact
retry or recovery does not reveal the new credential or CSRF again. This
selection adds no HTTP route and does not enable phone OTP or MFA rotation.

When both verified-email methods are selected, use
`NewSingleFactorRotationExecutor` with their two matching profiles and the
same reader. The original session method selects its own native authority;
neither method borrows the other's admission. Existing password and
standalone selections are unchanged.

For identified single-factor passkey sessions, use
`NewPasskeyRotationExecutor` with the matching native passkey reader,
RP namespace and owned passkey authority. Rotation rechecks the exact
original credential, RP mapping and known-empty factor generation before
committing. It preserves original user-verification assurance and lifetime.
This does not select passkey MFA, add a browser route or share authority
with another profile.

Use `NewSelectedSingleFactorRotationExecutor` when composing any explicit
combination of these additional methods. Supply the matching native reader
and exact passkey authority for selected passkey rotation. Unset methods do
not acquire another method's admission, and the original verified-credential
behavior remains available.

Compose `NewRotationExecutor(pool, RotationExecutorConfig{Execution: nativeConfig,
Sessions: authenticatingReader})` with the core `session.NewSessionRotator`.
The reader must be the exact trusted service that authenticated the original
cookie/bearer. Core preparation privately generates the successor; native
execution compares current primary owners, locks the original source and commits
its one-version successor, old-digest retirement, required audit/lifecycle and
command receipt together. The absolute caller deadline also bounds commit.
Rotation preserves original issuance/authentication/remember policy, family and
every non-session authority. It cannot repair or renew a stale authority vector.

Install `RotationMigrationSource{Schema: schema, Version: permanentVersion}`
after the existing base/issuance/revocation history, through the sole migration
runner. Its transaction takes a session-table write lock, backfills one token
claim per populated session and installs invoker-only writer guards. Budget the
complete populated installation in a reviewed maintenance window; this is not
an online chunked backfill. Existing session payloads and older checksums remain
unchanged. Guards prevent digest reassignment and irreversible retired-digest
resurrection even through older binaries/direct writers. Deleting a payload also
terminally retires its digest. Runtime
writer roles must not have `TRUNCATE`, trigger-disable or schema-alter privileges;
these guards are not a security boundary against a privileged database owner.
No destructive downgrade
or retirement/evidence deletion is supported. Terminal claims and retained
rotation metadata outlive prunable live payloads; privacy retention obligations
remain part of the unfinished full lifecycle implementation.

`ExecuteRotation` accepts only the original opaque request. `MapRotationRequest`
is an exact structural projection, not substitute authentication; raw
`MapCommand`/`Apply` rotation remains forbidden because it lacks that admission.
`RecoverRotation` uses current result-access policy and exact retained complete
intent, including original deadline and transport. It works without a live old
session/admission, never reserves a missing command or replays effects, and
returns historical receipt/session metadata only. Corrupt or missing ancillary
evidence fails closed without erasing known commitment. Core replay/recovery
never deliver a token/cookie; only a new error-free commit can reveal once.

After process restart, `RecoverRotationCommand(ctx, exactRecoveryQuery,
trustedCurrentCaller)` returns the exact historical command/version/audit
receipt without the original request, admission, reader instance or bearer.
Reconstruct the public reader/executor configuration; do not manufacture a new
rotation request. Supply every original safe query scope field and an
independently authenticated current caller. Current policy governs disclosure.
Missing/denied queries return no history and never reserve a command. Live
pending does not renew its lease; expired pending reconciles through the sole
kernel owner and frozen participants. Missing/conflicting evidence cannot prove
rollback. Pruning live payloads does not erase committed receipts. No session,
credential, current authority or permission to retry is returned.

Retired-token denial and explicitly composed family-replay revocation are
implemented. Selected organization/factor/passkey
profiles, complete cleanup/privacy handling and whole-unit release gates remain
unfinished; ordinary rotation is not a claim of full session lifecycle parity.

### Protective retired-token replay checking

Explicitly compose `NewFamilyReplayGuard(pool, FamilyReplayGuardConfig{Execution:
nativeConfig, LookupKeys: retainedValidationKeys, ActorID: trustedServiceActor})`.
Use the same one to four retained HMAC keys as the primary reader and a configured
service-account actor whose current policy permits protective family revocation.
Install the existing family, rotation, kernel, audit and lifecycle migrations;
the guard adds no tables or journal. Configuration borrows the primary pool and
policy dependencies and starts no goroutines.

`CheckReplay(ctx, FamilyReplayInput{TenantID: tenant, Token: parsedToken,
CommandID: stableID, CorrelationID: correlation})` derives the owner and family
only from exact primary retired-token lineage. The caller cannot choose them.
It authenticates nobody: the operation is a denial-only protective mutation.
Current service policy, original absolute expiry, locked family-version CAS,
protected service audit and lifecycle effects govern the sole transaction.
Concurrent distinct commands have one winner; exact retries preserve the
original receipt and changed intent cannot borrow a previous success. Blocking
the human owner does not disable this protective action. All retained keys,
input tokens and guard configuration deny JSON export and diagnostic traversal.

A zero result with nil error means no eligible replay was observed. Active,
absent, foreign-tenant and absolutely expired tokens reserve no command. This
does **not** authenticate a token or prove that an earlier command rolled back.
Original idle expiry is not the retention cutoff: rotation extends idle activity
while preserving absolute lifetime. Application-clock/policy latency cannot
extend the primary expiry or final commit budget.

Keep the returned safe binding whenever the outcome is uncertain. After restart
or absolute token expiry, `RecoverReplayCommand(ctx, exactRecoveryQuery,
trustedCurrentServiceCaller)` returns only historical command/version/audit
metadata under current access policy, without needing the token. Live pending
does not renew its lease; expired pending uses existing participant recovery.
Missing or inconsistent evidence remains uncertain and never authorizes retry.

Ordinary `SessionService.Get` remains read-only and still denies retired tokens.
The explicitly enabled transport owner must invoke this guard on presented
credentials and enforce origin/CSRF and source/transport policy before mutation.
This is not automatic HTTP wiring, an authentication endpoint or a new authority
cache; these transport/composition requirements remain separate platform work.

### Bounded expiry cleanup

Install `CleanupMigrationSource{Schema: schema, Version: permanentVersion}` after
the complete base/rotation history. It adds an owner/expiry index and retained
result evidence without changing populated records or earlier checksums. The
transactional index build can block writes; budget its installation explicitly.
Do not give runtime roles trigger-disable, schema-alter or `TRUNCATE` privileges.
The existing rotation deletion trigger is required to terminally retire digests.

`NewCleanupService(pool, CleanupServiceConfig{Execution: nativeConfig,
ActorID: trustedServiceActor, MaximumBatch: batchLimit})` enables maintenance
under the configured current service policy. `MaximumBatch` is 1..10000; the
service borrows the existing primary/kernel/audit/lifecycle dependencies and
starts no goroutine. Default repositories/readers expose no cleanup operation.

Call `CleanupExpired(ctx, CleanupCommand{TenantID: tenant, UserID: owner,
CommandID: stableID, CorrelationID: correlation, Limit: limit})` for an explicit
owner partition. Current policy must permit that configured service actor to
maintain the selected owner; input cannot select the actor or clock. A limit
above the configured maximum or any invalid scope fails before reservation.
This is maintenance, not an authentication endpoint or a global scheduler.
Reference-server scheduling and broader privacy erasure remain separate work.

One existing-kernel transaction selects at most `Limit` indexed expired
candidates using database time, locks and rechecks their current expiry, skips
busy rows, and prunes live payloads with terminal digest retirement. It does
not scan past locked candidates to fill a deletion quota. A concurrent refresh
survives; other tenants/users and active payloads are untouched. Natural expiry
does not increment session/family/user authority. Retained issuance, rotation,
revocation, proof-use and command records are never removed by this operation.

The same transaction records historical count/lag evidence, service audit
`identity.session.expire` with reason `completed`, and `session.expired.v1`
maintenance lifecycle metadata. The record-free receipt has zero before/after
versions: it is not a new session authority. Audit failure rolls back deletion,
tombstone changes and all effects. A zero-row pass is a committed observation,
not proof that no locked or subsequently expired rows exist.

`CleanupResult` includes the command outcome and, only after verified success,
`Deleted`, `ObservedAt` and `RemainingLag` for that partition. Lag includes
locked expired rows, saturates at 8760 hours, and describes the database-time
observation—not the live backlog at the time a caller reads a historical result.
Exact retries return the original count/lag without deleting another batch;
changed scope/correlation/limit under the same ID conflicts. New batches need
new IDs. Retain safe command scope for `RecoverCleanupCommand` after restart or
uncertain acknowledgement. Current trusted service access policy governs
disclosure; live leases are not renewed and expired pending uses existing
frozen-participant recovery. Missing/corrupt evidence never proves rollback or
authorizes retry. An ancillary evidence error preserves known commitment but
returns no invented counts or timestamps.

### Owned session listing

`NewListService(pool, ListServiceConfig{Sessions: primaryConfig,
Listing: session.ListConfig{Authorization: policy, PolicyRevision: revision,
MaximumDuration: budget}})` composes the real primary authentication reader,
existing authorization service and one bounded joined page query. No application
domain store is required. Its explicit repository budget cannot exceed the
whole listing budget. Native authentication retains its single-factor profile;
unsupported authority dimensions deny rather than being ignored.

Apply `ListMigrationSource{Schema: schema, Version: permanentVersion}` after
the base session migration in the sole composition history. The new
tenant/user/audience/session index supports bytewise exclusive keyset traversal.
Its transactional build can block writes: size and schedule populated installs
explicitly. It neither rewrites records nor changes historical SQL/checksums.

Pass tenant, actual cookie/bearer credential, safe correlation, `Limit` 1..100
and optional cursor/`IncludeInactive` to `List`. Current user/audience scope is
derived from authentication, not request identifiers. The primary reader scans
at most `Limit+1` raw rows in one statement; the service returns at most `Limit`
safe device projections. Filtering can yield an empty page with a continuation.
Labels remain empty until the owned metadata writer is implemented. Revoked
family/session and exact expiry metadata are not live authentication authority.
Cancellation, corrupt records, current-policy denial and primary outage return
no partial page or stale fallback. The pool is borrowed until calls finish.

### Owned self-logout

`NewSignOutService(pool, SignOutServiceConfig{Execution: execution,
Validation: validation, Cookie: cookie, MaximumDuration: budget})` composes
the primary reader, native executor and core service without application stores.
Set `validation.Clock` to nil: `execution.Clock` owns both phases. Its schema,
authority profile and policy are shared; existing validation key/audience and
read-budget rules still apply. Install the selected kernel, authorization,
session/issuance, revocation, audit and outbox migrations before calls. Final
signin proof issuance is not a mandatory dependency of ordinary logout.

Pass a canonical host-generated command ID, correlation, tenant and explicit
cookie/bearer transport to `SignOut`; the credential may be absent. Successful
cookie results provide secure deletion metadata, not another token. Never clear
transport state on an error or unknown outcome. Retain the returned recovery
scope and use `RevokeOneExecutor.RecoverRevokeOneCommand` with current result
access policy before attempting a replacement for an ambiguous command.
The native executor can be reconstructed with the same pool/execution profile
and an owned `NewSessionService` reader; historical recovery never requires
the revoked credential or its expired private admission. The HTTP owner must
still enforce canonical parsing, mixed-source rejection and origin/CSRF policy.
Full session lifecycle and release verification remain pending.

Experimental Go 1.27 durable adapter. Forward-only migrations and bounded
primary `Get`/digest `Lookup` reads preserve complete native session records,
resolved lifetime limits, original nanosecond timelines, full uint64 authority
versions and revocation tombstones. Native family revocation now participates
in the sole identity PostgreSQL coordinator. Explicitly configured native
authenticated issuance now checks current owners and atomically stages records
and original proof use. Owned authenticated cookie issuance now composes real
audit/outbox effects with the core's commit-gated token custody.
**General bearer issuance, browser-container policy,
privacy cleanup, devices and complete session profiles remain unfinished.
Single-factor stateful opaque validation now has owned primary composition;
this is not yet a complete login service.**

## Bulk native revocation

The configured `NewRepositoryWithIssueAdmission` contributor registers
revoke-other and revoke-all. Install `RevokeSetMigrationSource{Schema: schema,
Version: permanentVersion}` after the base history, alongside the kernel,
issuance and selected audit/outbox migrations. This forward migration retains
command result counts and adds an active-owner selection index. Existing
records and historical checksums are unchanged; the transactional index build
can block writes and requires explicit populated-deployment scheduling.

`NewSetRevocationService(pool, SetRevocationServiceConfig{Execution: execution,
Validation: validation, MaximumSessions: maximum, MaximumDuration: budget})`
composes credential authentication, current policy and native atomic mutation.
Set `validation.Clock` to nil: `execution.Clock` owns both phases. It starts no
goroutines and accepts no application domain stores or transaction callbacks.
Use `RevokeOther`/`RevokeAll` with actual tenant-bound cookie/bearer credentials,
host command/correlation IDs and, for all, explicit source disposition and exact
positive user-authority CAS. Final-signin issuance is not a bootstrap dependency.

`MapRevokeSetRequest` structurally maps an original opaque core request; it
does not authenticate or authorize execution. Raw `MapCommand` cannot supply
the source-admission deadline. `NewRevokeSetExecutor` accepts the exact trusted
reader that prepared requests and the same execution profile. Native deadline
conversion uses primary time and cannot extend admission during audit/outbox
persistence. Do not substitute an application transaction or caller-ID workflow.

`RecoverRevokeSetCommand` on a reconstructed executor takes the exact original
safe recovery scope plus currently trusted result-access policy context. It
returns historical command metadata and retained count/version/disposition,
never a bearer or permission to execute. Missing/foreign scope cannot reserve
a command. Missing/corrupt retained metadata produces an error and zero success
metadata, preserving a command commitment already proven by the journal.
Payload pruning does not remove native evidence. Recover the original command
rather than minting another ID after an unknown outcome or failed disclosure.

The native effect selects all active-state sessions for the authenticated user
within the tenant, across audiences, in bounded bytewise keyset chunks. The
configured maximum counts target rows, not pages: an excess row denies the
entire mutation rather than truncating it. Expired/family-denied active-state
records are also tombstoned. Corrupt records or current-owner denial abort the
complete set. The kernel's existing tenant transaction mutex serializes owned
issuance and mutation; there is no second lock or invalidation authority.

Revoke-other always preserves the source. Revoke-all has explicit source
disposition. A preserved source retains bearer, lifetime, authentication and
user authority, advancing only its session/snapshot version. Included sources
and targets retain their original immutable payload behind terminal tombstones.
Required audit, lifecycle and retained count/disposition evidence share the
coordinator's sole transaction and rollback. Original admission remains bounded
by the earlier freshness/expiry deadline; native checks cannot renew it.
Retained scoped recovery evidence survives session payload cleanup, but corrupt
or conflicting evidence never proves success or authorizes a new mutation.

## Single-session native revocation

The native SSO provider-deletion consumer can revoke one exact enterprise
session after the provider has already denied local use. Install both versions
of `SSOProviderDeletionSessionRevocationMigrationSource` after the configured
single-session journal and any legacy purpose replacements. Pass the exact
installed validated purpose constraint; its name and complete prior predicate
are preserved. Roll back the caller code without rolling back the schema.

The SSO owner locks the exact provider tombstone, deletion generation,
pending consumer contract, and original provider-account link in the same
coordinator transaction. The session PostgreSQL owner checks the original
issuance and compares the exact session snapshot before writing its ordinary
revocation record. It does not reauthenticate the target, remove its record,
revoke its family, or acknowledge deletion completion.

Discovery callers can verify up to 64 original command IDs in one call to
`ObserveSSOProviderDeletionIssuances`. It uses the native issuance journal,
returns only positive supported receipts in input order, and does not depend
on whether the session row is still present. A missing receipt cannot
classify a missing command or authorize deletion acknowledgement.

Use `ObserveSSOProviderDeletionRevocations` to read the exact opaque session
targets of up to 64 distinct original provider-deletion revocation commands
for one tenant. It uses the retained single-session revocation journal and
does not depend on a surviving session payload. Other revocation purposes,
other tenants and missing receipts are not results; absence proves no cache
or lifecycle action. The provider owner must establish its own cascade links
and current authority before disclosing or acting on these targets.

Install `SSOProviderDeletionAcknowledgementMigrationSource` after the kernel
command journal and session base schema. The SSO owner holds the original
provider scope and exhausted source checkpoints in native Work. The session
owner writes one final checkpoint for that generation with the canonical
receipt, using PostgreSQL time and its current evidence key. The receipt
survives session cleanup and uses the existing exact command for recovery.
Retain all evidence keys used by live receipts. Observing or recovering the
session receipt does not apply it to the provider's cascade or close any
other consumer.

The provider reconciler can use
`ObserveSSOProviderDeletionAcknowledgementInWork` during its exact protected
command, locking the immutable receipt while verifying its signature and
scope in the caller's transaction. The reconciler still owns provider
authority and any mutation of its own consumer ledger. The exact
provider-bound SSO settlement command may use this read for its original
cascade and generation; it cannot write or recover the session checkpoint.

The explicitly configured `NewRepositoryWithIssueAdmission` contributor also
supports the closed `session.NewRevokeOneCommand` variant. Install the additive
`RevokeOneMigrationSource` at a permanent version after the family history,
merging it with issuance and kernel migrations in the existing single history.
It does not rewrite historical SQL or populated session records.

Mapping retains the complete original record, policy and authority vector.
The sole coordinator checks the exact registered invocation; the adapter locks
current directory, credential, authorization, target and family state before
mutating only the target. The physical record/version remains its original
snapshot; `session_revocations` retains the terminal version successor and
command binding independently of payload cleanup. Audit and lifecycle effects
share that transaction. Missing infrastructure and ambiguous/corrupt recovery
evidence never prove noncommit or authorize another transition.

This currently supports active single-factor self-service targets with the
configured owner profile, not anonymous/factor/passkey or administrative
variants. Construction and structural mapping do not authenticate a caller:
the owned execution service supplies opaque current caller admission and policy
before reservation. Public idempotent signout and revoked
or expired-target management remain required work. No bearer is issued here.

`NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: ..., Sessions:
reader})` owns the kernel/native/audit/outbox composition. `reader` is the exact
trusted service that returned the positive caller result. The existing execution
configuration supplies deployment profile, bounded clock, policy revisions and
coordinator keys; final-signin proof composition is not required for revocation.
Use `reader.PrepareRevokeOne(caller, command)` and pass that original opaque
request to `ExecuteRevokeOne`. Structural `MapRevokeOneRequest` is not admission.

The mapped intent retains both complete caller and target records and the
unchanged original deadline. The executor checks original custody/current
policy before reservation, locks current source/target owners on the primary,
orders both session locks deterministically, and checks original admission
before commit. The transaction/commit budget cannot outlive the remaining
original validity. Primary database time caps a monotonic deadline anchored
before the clock query, so application-clock skew and slow audit/outbox work
cannot extend that validity. Copies and retries do not restart that window. Exact replay
returns the original retained receipt without another mutation or effect.
`RecoverRevokeOneCommand` observes historical scoped metadata under current
result-access policy, including after reconstructed executor composition; it
does not reconstruct a bearer, authenticate the caller or authorize execution.
Absent, expired and already-revoked public logout semantics remain unfinished.

## Owned stateful authentication

`NewSessionService(pool, SessionServiceConfig{Repository: ..., Profile: ...,
Validation: ...})` returns the core service with the owned primary reader.
Select `session.StorageStatefulOpaque`, audience, retained digest keys, trusted
clock and explicit bounded read/clock budgets. The profile is the same trusted
single-factor deployment/method/credential-owner profile as native admission.
Repository's budget cannot exceed validation's. Construction has no IO.

`Get` performs exact tenant/digest lookup across at most four retained key
versions and denies ambiguity. It checks live session/family tombstones, exact
owner-derived scope keys, directory status/epochs, user security and identifier
epochs, exact credential ID/kind/owner/version/expiry and current authorization
epoch through public owner APIs. It never substitutes aggregate CAS versions,
original authentication metadata or a stored record for current authority.
Identifier projection uses its owner's finite 128-record bound; incomplete or
corrupt owner state denies rather than becoming a partial positive result.

The earliest read-start sample precedes token lookup. Evidence lasts at most
20 seconds from that sample, capped by credential and session expiry and the
core uncertainty deduction. Copies and delayed responses do not renew it.
Missing infrastructure fails closed; there is no stale cache fallback.
Authentication does not grant authorization, update activity, refresh a token,
consume a proof or perform any durable mutation. Reuse requires the core
result's private-custody `ValidateAt` with trusted current time.

Apply kernel directory/status/identifier/credential, authorization-authority
and session migrations first; this constructor does not bootstrap them.
Borrow the primary pool until all calls finish. The service starts no
goroutines and supports concurrent calls. Organization, factor, passkey and
anonymous profiles explicitly deny until their separate owners compose.
Browser credential extraction, CSRF and container policy remain HTTP/core
responsibilities. Automatic transport replay-guard wiring, remaining profiles and release gates
remain pending.

## Adoption and API

`NewRepository(pool, Config{Schema: "identity_session", MaximumDuration:
time.Second})` accepts the caller-owned `go-postgres` PRIMARY pool. It performs
no IO. Apply migrations first and close the pool only after all calls finish.

`MigrationSource{Schema: "identity_session", Version: 10}` returns one atomic,
forward-only install. The version is an example: the platform composition owns
its permanent allocation in the single `go-migrations` history. Compose this
source with the installed kernel history and run the owned migrations Runner
and PostgreSQL backend. The kernel's `identity.users` table is a prerequisite.
Never use independent competing ledgers, renumber applied versions or silently
adopt an occupied schema. `public`, `identity`, `information_schema`, `pg_*`
and noncanonical schema names are rejected. There is no destructive down SQL.

To enable native revocation, use
`RevocationMigrationSource{Base: MigrationSource{Schema: "identity_session", Version: 10}, Version: 11}`
with an additional permanent version greater than the base in the same history. This
forward-only migration adds retained mutation bindings without changing the
original session install or live records. The original two-field
`MigrationSource` remains unchanged and returns only the read-only install.
Register the repository alongside the owned kernel, audit and outbox
contributors. Its descriptor is `identity.session.store` version 1 and it
declares `identity.session.revoke-family`; the default constructor does not
register issuance.

## Protected native issuance

`NewRepositoryWithIssueAdmission(pool, config, IssueAdmissionConfig{...})`
freezes a trusted single-factor self-service profile: deployment authority,
authorization namespace, audience, authentication method and credential
kind/owner. Configure the coordinator's trusted final-authentication authority
and namespace separately. Neither profile comes from request input.
Organization, factor and passkey profiles deny until their native owners are
composed; no applicable authority is dropped from the original record.

Compose `IssueMigrationSource{Base: RevocationMigrationSource{...}, Version: ...}`
with kernel proof-use, directory, status/credential and authorization-authority
migrations in one ordered permanent history. Issuance evidence survives session
payload cleanup and cannot be silently pruned during command reconciliation.

Map the closed `session.SessionCommand` with `MapCommand`, then use the
coordinator's `PrepareAuthenticatedCommandPlan`/`ReserveAuthenticatedCommand`
with the same original opaque final-authentication proof. Ordinary reservation
rejects issuance even when its structural command is valid. The adapter compares
every original proof field and complete snapshot, locks current native owners,
preserves original family issuance time and denies absent/stale/revoked families.
A genuinely new family requires version1; concurrent uniqueness waits cannot
overwrite a retained family or reset its authority. The same Work persists
family, session, proof use, native issuance evidence, audit and lifecycle.
Final comparison includes the complete stored session and primary expiry.

No raw bearer is generated, stored or returned by these adapter methods.
Replay returns retained command metadata, not another credential. This native
path is a prerequisite for the core issuer's reveal-once bearer custody and
container policy, not a replacement for that unfinished service. Integration
checks use the production session repository and real PostgreSQL; test-owned
audit/outbox contributors prove transaction atomicity, not complete production
delivery composition. Full coverage, mutation and release gates remain pending.

### Owned authenticated cookie issuance

`NewIssueExecutor(pool, IssueExecutorConfig{...})` owns composition of the native
repository, kernel coordinator and production audit/outbox contributors. Supply
the primary pool, `Repository` configuration, trusted `Profile`, retained
`Coordinator` keys/final-authentication namespace, existing `Authorization`
service, trusted `Clock`, `PolicyID`, positive `PolicyVersion` and
`AuditRetentionVersion`. Execution work uses the coordinator's 1ms..30s
maximum duration or any earlier caller deadline. Synchronous detached kernel
cleanup may outlive that deadline; each cleanup phase has its own bounded
coordinator budget, rather than one whole-call return deadline. Dependencies are
borrowed, immutable and concurrency-safe; construction performs no IO and
never runs migrations. Apply the kernel proof-use, directory/status/credential,
authorization-authority, native session/issuance, audit and generic/identity
outbox migrations first. Missing storage fails closed.

Pass this executor to `session.NewSessionIssuer` with the **same** trusted
authenticator, independent session digest key, explicit cookie policy, token
size and duration. The core generates and privately retains the original token
in `Prepare`; the adapter receives only its opaque `IssueRequest` and exact
digest-bound native record. Applications supply neither stores, transactions,
registries nor workflow orchestration. Current self-service identity and policy
are derived from the original authenticated command, not request-selected
decision attributes. Issuance currently supports the configured single-factor
profile; organization, factor, passkey and anonymous variants remain unavailable.

The executor checks current access before reservation. The native participant
checks all selected authority dimensions under the protected transaction before
effects and again before commit. Session, family, proof consumption, retained
issuance evidence, audit and lifecycle notification commit together. Core
delivery reveals the token only after a new exact committed result; cookie
attributes have an empty value until an explicitly authorized transport combines
them with that token. `ExecuteIssue` historical replay and `RecoverIssue` never
deliver credentials. Recovery compares complete original input and current
access, uses only the existing primary journal/recovery owner and cannot reserve
missing input, renew live leases or refresh original proof authority.

Retain the original safe request/proof for exact-input recovery and fingerprint
keys/policy versions while an outcome may require reconciliation. Never prepare
a new token to retry an uncertain command. After a process restart,
`RecoverIssueCommand(ctx, exactRecoveryQuery, trustedCurrentCaller)` returns
historical command metadata without original proof or token custody. Supply all
original safe scope fields and the independently authenticated current caller,
not request-selected actor/tenant overrides. Current policy governs disclosure.
Missing/denied commands are indistinguishable; recovery never reserves them.
Live pending remains observational; expired pending uses the kernel's frozen
participant reconciliation, and missing/conflicting evidence remains unresolved.
Successful reconciliation does not return a session or any bearer/cookie and
does not authorize retrying issuance. Structural
historical sessions are not current authentication evidence. Browser maximum
session/container policy, automatic transport replay-guard wiring and complete login
composition remain required future work. Real PostgreSQL integration covers the
owned executor and production audit/outbox path, unlike the contributor-only
transaction fixture above. Full release coverage/mutation gates remain pending.

`MapCommand(session.NewRevokeFamilyCommand(...))` maps the closed native
command's complete expected-version intent. Prepare a native feature plan with
subject `session_family`, security action `identity.session.revoke`, lifecycle
`session_family.revoked.v1`, exact expected/successor versions and selected
standard (or privileged protected) retention. The coordinator checks registry,
budgets, digests and the native owner's mandatory declarations before reserving.
Only its `ApplyFeature` invokes the registered repository. Direct `Apply` on a
borrowed, foreign or returned Work fails; the constructor accepts no coordinator,
transaction or registry. Authorization belongs to the owning service, before
reservation. This trusted adapter is not a public revocation endpoint.

Revocation changes exactly one owned active family's tombstone and version,
never its sessions' original snapshots. Missing, stale, already-revoked and
foreign-owner targets return redacted conflict without disclosing foreign
existence. Exact same-command replay is handled before mutation by the sole
coordinator. Required audit/lifecycle effects and retained mutation evidence
commit with the transition. Errors require coordinator Abort; a failed commit
stays Unknown until primary recovery proves its original result. Recovery reads
retained exact command bindings, never infers success from current family state.
No adapter cleanup prunes those bindings; their journal FK prevents premature
command retirement. Retention/privacy retirement remains a later owned policy
boundary, not permission to treat pruned evidence as noncommit.

`Get(ctx, tenant, sessionID)` and `Lookup(ctx, tenant, session.TokenDigest)`
return a structural `StoredSession`. Both use one joined primary query and a
finite read budget. Earlier deadlines win; cancellation, deadline, absence and
unavailability are redacted. No SQL diagnostic or partial record escapes.

`RequireSession(ctx, work, Config{Schema: "identity_session", MaximumDuration:
time.Second}, frozenSession)` borrows the owning transaction's query cursor
(`identitypostgres.Work` or a trusted primary `pgx.Tx`). Freeze the exact original
session in the owning command before reservation. The native query compares
physical indexes, complete stored snapshot, authentication linkage and lifetime
without replacing any field. It requires active session/family state and exact
versions, takes share locks on both, and checks database time **after** acquiring
those locks. Earlier caller/Work deadlines win; rows close before return and
locks remain until the original coordinator commits or aborts.

This is only session-owned admission, not full session authentication. Native
participants must still check current global/tenant/user/identifier/credential,
authorization and every applicable organization/factor/passkey authority, plus
authentic proof and final temporal validity. Passing a pool/autocommit queryer
cannot prove protected admission. The owning native participant must fence
scope/lifetime and poison/abort Work on every failure, including ignored denial.
No bearer, authority lease, policy decision, refresh or new session is returned.
Missing/revoked/expired/unequal rows deny uniformly with `identity.ForbiddenError`;
invalid inputs and storage/corrupt rows retain redacted typed classifications.

## Native password-signin session effects

`NewPasswordSigninEffect(Config, IdentifierAdmissionConfig)` freezes the bounded
single-factor password admission profile without IO. Install
`PasswordSigninMigrationSource` after `OTPIssueMigrationSource`, using a permanent
unused migration version in the existing single history. The forward constraint
extension preserves populated session and retained issuance records.

The registered `identity/password/postgres` participant calls `Apply` only in
its original coordinator `Work`, with the original paired password/pre-auth
command, selected verified recipient and pre-auth snapshot. It must first
verify actual password and cookie possession, authentic proof provenance,
complete request intent and risk/policy admission. Structural session mapping
is not authentication. The effect fences current directory, selected credential
and authorization without retargeting anonymous command scope; it stages
pre-auth consumption, family/session and retained issuance in that same Work.
Original expiry is checked after waits. Every error must reach coordinator Abort;
provisional success must not disclose a bearer before a known original commit.

`Recover` runs only during that participant's sealed recovery invocation. It
checks retained original issuance commitments, including after session payload
cleanup, but returns neither a credential nor current access authority. The
coordinator reconciles all participants. This seam does not implement password
comparison, public login orchestration or an HTTP endpoint.

## Native password-signup session effects

`PasswordSignupSessionFields` and `PasswordSignupSession` preserve the complete
original single-factor session, including remember policy and CSRF, in the
closed paired signup command. Signin and ordinary metadata cannot substitute
for signup custody. Mapping grants no authentication or signup policy decision.

`NewPasswordSignupEffect` borrows registration's exact native participant and
sole coordinator `Work`. After the kernel registration domain has staged the
new user, pending identifier and password reference, `Apply` matches their
retained original-command binding and checks actual current directory,
recipient/credential and selected-user authorization. The authorization owner
must explicitly bootstrap the new subject in that same transaction; missing
authority denies. Anonymous command scope remains unchanged. Session, family,
issuance evidence and original pre-auth consumption commit or roll back together.

Install the kernel's credential and identifier-retirement histories, then its
`PasswordRegistrationMigrationSource`. Install `PasswordSignupMigrationSource`
after the session password-signin history, at an unused permanent version.
Existing populated records and prior migration checksums remain unchanged.

The native password owner remains responsible for HIBP/hash/risk admission,
password material, original cookie possession, field policy and authentic proof
provenance. It must decide that verification and MFA are **not required** before
selecting full-session issuance. Every effect error must abort the original
Work; provisional success cannot reveal credentials. Repeat temporal admission
after later owner/coordinator phases. This seam is not a public signup service.

`Recover` inspects the signup-specific retained commitment only during the
participant's recovery invocation. `ReadPasswordSignupIdentity` provides bounded
primary inspection of original user/session/family IDs, even after payload
cleanup. Neither grants access, restores a bearer, authorizes disclosure or
proves the whole command outcome. Signin/OTP commitments cannot satisfy signup.

## Security and tradeoffs

- These are trusted storage APIs, not unauthenticated public endpoints.
- A found record is **not** authentication, authorization or current-validity
  evidence. Deny revoked records/families and compare every applicable current
  authority before accepting a credential. Neither timestamp nor construction
  proves a source read or renews the original freshness bound.
- The returned native session retains its original family version. The current
  family's version/status are separate facts; they never replace the snapshot.
- Only tenant/version-bound digests are indexed. Raw bearer tokens and opaque
  authenticated proofs are never stored or reconstructed. All returned digest
  bytes are compared in constant work; database lookup is not constant latency.
- Schema-versioned bounded JSONB stores one complete explicit native projection.
  Missing, null, unknown and malformed fields fail closed on reconstruction.
  JSON numbers are decoded directly into integers, never through float64.
- UTC, fixed-width nanosecond text preserves exact timeline precision and
  bytewise expiry ordering. Standard PostgreSQL timestamptz would round these
  native timestamps. Expiry indexes are preparation, not an implemented cleanup.
- Protect database access, backups and retention: non-bearer authentication
  metadata and authority scope keys still correlate users. Do not log records,
  digests, query arguments or driver diagnostics.
- PostgreSQL uniqueness/FKs enforce exact tenant/session/digest and parent
  relationships. Cross-tenant absence does not disclose a foreign record.

## Operations, verification and FAQ

Use the `integration` build tag and an explicit task-owned loopback
`IDENTITY_SESSION_POSTGRES_TEST_DSN` for tests. Missing selected infrastructure
fails, never skips. Unit and fuzz tests cover reconstruction; integration tests
use the real owned migration runner and PostgreSQL. Their parent-table fixture
does not replace eventual full-kernel/reference composition evidence.
Native revocation tests additionally compose the actual full kernel migrations,
populated session upgrade and real contributor/coordinator. Audit/outbox SQL
seams prove atomic rollback and visibility, not production adapter interoperability.

**Can this adapter issue or authenticate sessions?** The configured owned issuer
and primary reader support the documented single-factor profile. Raw repository
reads reconstruct structural data only. Final proof consumption and effects use
the sole identity PostgreSQL coordinator, never a private issuance transaction.

**Can a revoked session become active on reload?** No: retained record and family
tombstones are returned explicitly. Reading them never alters state or authority.

**Can a deployment change remember-me defaults for existing sessions?** No:
reconstruction retains all resolved durations and rejects values needing new
defaults or clamping.

See `CHANGELOG.md`. Complete mutation, coverage, API/catalog, clean-consumer,
kernel/reference composition and release gates remain pending.
## Native privacy eligibility

For native anonymization, select `NewAnonymizedSessionPayloadCleaner` with the
same `identity/session` contract and retention policy revision used at
admission. Call `Sweep` from trusted lifecycle dispatch with the exact tenant,
subject, cascade ID, and generation. It checks the current primary hold in
the same transaction as payload removal and leaves a held subject unchanged.
Retry the same scope on an uncertain return or when payloads remain. Even
`SessionPayloadsDrained` only describes this payload store: retained
rotation/update records, account memberships, cache invalidation, and final
cascade acknowledgement are separate.

For native MFA OTP completion input, install the ordinary issuance history,
the subject/session index from `UserAnonymizeCacheTargetMigrationSource`, and
the validated kernel `UserAnonymizeMFAOTPInputMigrationSource`. The index does
not require a cache. `CheckUserAnonymizeMFAOTPInputStorage` checks the physical
index without installing it. Upgrade terminal replay readers before disposal.

`EraseUserAnonymizeMFAOTPInputPage` borrows the caller's primary transaction
and checks the exact admitted `identity/mfa` contract and live hold before
reading receipts. Start with an empty cursor and retain the next cursor only
after commit. Roll back on any page error and retry from the last confirmed
cursor after an uncertain commit. The page traverses retained native issuance
history, preserves non-OTP receipts, and does not acknowledge the MFA owner
or finalize the user. It cannot discover originals missing from that history.

`ReadUserAnonymizeMFAOTPLoginOriginals` is the read-only counterpart for native
MFA reconciliation. Lock the exact current consumer admission and hold before
calling it in a bounded primary transaction. It scans at most the requested
number of retained issuance receipts across all purposes, then returns only
OTP sign-in original command IDs. If it reports more history or an error, the
result cannot establish exhaustive coverage. The caller must authenticate each
original and separately reconcile pre-session or otherwise unattributed work;
the reader cannot acknowledge MFA or advance the cascade.

`NewRepositoryWithPrivacyExportAdmission(pool, config, profile)` explicitly
opts the same store into `identitypostgres.PrivacyExportAdmissionContributor`.
Use trusted deployment, policy namespace, audience and method/kind/owner fields
as for identifier eligibility below. Existing constructors remain opted out of
privacy; this constructor does not enable identifier admission.

`CheckPrivacyExport` reads only the exact selected live invocation. It derives
all applicable primary owner keys from the original session and compares the
request's expected **user security authority version**, not the identifier or
aggregate identity version. Initial and final checks keep the same original
session, credential linkage and authority versions; privacy allocation cannot
refresh them. Directory, user/credential and authorization checks precede the
complete session/family share locks and primary-time expiry check. There is no
pool fallback, independent transaction, write, bearer issuance or policy engine.

The current native profile denies organization, factor and passkey applicability
rather than omit their owners. Complete multi-owner platform support is still
required. Eligibility alone is not fresh reauthentication, one-time proof
consumption or queued export admission. Public privacy execution remains closed
until native proof, all contributor cuts, effects and recovery are composed.

`NewSessionPrivacyExportContributor(config)` selects `identity/session` for
the staged subject projection. Register it separately from the native
admission repository, using the same installed session schema. Enable kernel
lifecycle position tracking across the entire corresponding native writer
cohort; a positive position does not qualify previously untracked history.
Only the selected tenant and subject's retained primary rows are staged at
admission, including revoked or expired rows that still exist. Each row
contains its opaque ID, creation, expiration, and last-activity timestamps.
Partitions above 255 rows or malformed records fail the request rather than
truncating it. This contributor does not enable HTTP, worker publication, or
an independently runnable export.

`NewPrivacyExportStatusReader` independently selects a primary-only status
read for a fresh ordinary password cookie. Supply the selected archive worker
configuration, current authorization service and policy revision, and exact
HTTPS origin. The action is `identity.privacy-export.status` for the
`privacy_export` resource identified by the job ID; the user and tenant are
derived from the original authenticated session. `StatusAdmitted` supports
the transport's per-subject admission before the scoped archive read. The
reader checks current policy and the same original session again before
releasing the retained job version, contributor receipts and cleanup state.
It never renews session evidence, starts a worker, or exposes an HTTP route.

`NewPrivacyExportCanceller` separately selects the native owner write.
Install `PrivacyExportObjectCancellationMigrationSource` before selecting it.
Pass the same fresh password cookie, exact Origin, and original stored CSRF
token and use the job version from status. `Cancel` denies download and
commits the retained cleanup obligations with the protected audit; it never
deletes archive bytes. Repeating the same incarnation reads its durable cleanup
under current authority, without a retry key or replacement erasure request.
An uncertain commit returns no provisional cleanup result; repeat with current
authority to recover what the primary retained.
The configured authorization service must evaluate locally and within the
call's deadline: both mutation and final commit check the exact policy under
primary locks. Do not configure a network policy adapter for this profile.

`NewPrivacyDownloadIssuer` separately opts into native grant issuance for a
previously published ready export. Install the Identity archive and native
preparation history, protected audit binding history, and Capability download
rotation migrations. Supply trusted origin, proof issuer and audience,
current policy, manifest evidence keys, and preparation encryption. `Issue`
requires the original fresh password-browser cookie and matching CSRF, plus
the exact export ID and publication generation. The original authority,
short grant expiry, one-use custody, retirement and audit are checked or
committed in their owning native transactions. A lost commit reply returns
the original command identity and uncertainty, never the proof. A new call is
an explicit rotation, not automatic recovery. No archive bytes, object-store
locator, organization or MFA profile, consumption, or HTTP route is enabled.

`NewPrivacyDownloader` is a separate opt-in for spending the grant. It uses
the original fresh password-browser cookie, configured origin, export ID and
exact generation, and the original opaque proof. A trusted
`PrivacyDownloadStorage` verifies the retained ciphertext before the protected
transaction. The transaction then rechecks the original current authority,
the exact staged publication and one-use reservation, and commits the protected
download audit with the spend. Close the returned bounded reader. Replay,
failure or uncertainty never returns bytes, and there is no implicit retry or
route registration.

# Native identifier eligibility

`NewRepositoryWithIdentifierAdmission` explicitly enables the same repository
as `identitypostgres.IdentifierAdmissionContributor`. Existing `NewRepository`
remains opted out. Register the same instance for the store descriptor and the
plan's separate read-only role; do not register a second duplicate store owner.
The constructor accepts only the primary pool, existing schema/read budget and
trusted deployment/authorization/audience/credential profile, never Work,
coordinator, registry, callbacks or an application-written domain store.

`Repository.CheckIdentifier` can run only under the selected live coordinator
invocation. It reads the exact command-bound session ID/version, checks every
required scope key, then uses the existing global/tenant, user/credential and
authorization owners before locking and rechecking the exact session/family
record and primary-clock expiry. Owner locks remain until the original Work
closes. Session projection reads acquire no locks before those owners; the
complete post-lock comparison rejects intervening changes. No replica,
autocommit fallback, independent transaction or network callback is used.

Initial comparison uses the original snapshot. Final comparison changes only
the identifier epoch supplied by the kernel's exact Work-owned mutation receipt;
the stored snapshot, credential ID/version, original proof metadata, issued time
and accepted activity stay unchanged. Reading a record does not authenticate its
bearer or manufacture fresh reauthentication. This eligibility check is not a
policy Allow, one-time proof consumption or complete workflow authorization.
Public protected identifier execution remains disabled pending those phases and
durable recovery composition.

`SessionAuthorityKeys` uses visible-ASCII canonical IDs under the session
owner's existing profile. Family keys bind tenant/user/family; session keys add
session ID. Versioned, length-framed SHA-256/base64url avoids delimiter aliases.
Compare these keys together with `identitypostgres.KernelAuthorityKeys` and
authorization's `AuthorityScope.Key`. Keys contain no versions or positive
validity evidence and must not be logged. Historical custom keys are rejected
by this profile, never silently transformed or adopted from a newer epoch.

Configure the exact authentication method and credential kind/owner used by the
issuer. Currently only single-factor sessions without organization/factor/
passkey applicability are eligible. Anonymous, multifactor and passkey-owned
sessions deny even if optional dimensions were omitted. Present unsupported
dimensions also deny; they are not skipped. Full support remains required in
the platform and needs the actual corresponding owners, not a configuration
override. Zero/malformed profile and missing pool/configuration are InvalidInput;
foreign, stale, revoked and unsupported sessions deny uniformly as Forbidden;
corrupt storage and unavailable primary reads are redacted Unavailable. Earlier
caller/Work deadlines win, and cancellation/deadline classifications remain.

## MFA completion record development

`NewSelectedSessionService` can explicitly compose `SingleFactor` profiles and
`MFAMagicLink` in one native primary reader. The MFA profile requires the same
deployment, policy namespace and audience as the selected primary profiles.
Immutable MFA provenance is dispatched first: failed or unavailable factor
authority never falls back to single-factor magic-link admission. Selecting
both profiles does not change the session's original authentication kind or
remove its factor dimension. Cache custody binds the complete selected set;
the original earliest authoritative-read deadline is retained. Omitting MFA
preserves the existing single-factor profile. This read selection alone does
not enable MFA logout; select `RevokeOneExecutorConfig.MFAMagicLink` with the
same profile for native revocation. The reference graph selects both when
`MagicLink.TOTP` is enabled. The MFA owner fences current confirmed enrollment
and factor generation inside the sole logout transaction for caller and target.

`NewMFATOTPCompletionEffect` composes the session-owned effect for the exact
native magic-link/TOTP completion profile. The MFA owner must authenticate
original primary/browser/child and current factor policy, acquire directory,
recipient and authorization fences before factor locks, verify the original
opaque code and record its transition. `Apply` requires that same recorded
TOTP handle and exhaustively compares original scope and command-bound session.
The factor dimension uses the MFA owner's `FactorAuthorityKey` and generation;
the single-factor admission profile still rejects factor applicability.

This initial profile preserves primary authentication at original continuation
issuance and passes the original resolved remember policy unchanged. It does
not consume the original grant or browser transaction again. Session/family and
retained issuance evidence share the existing coordinator transaction. `Recover`
votes from the retained tuple and complete record commitment, never a bearer or
current live payload. Positive protected-path integration, public completion and
reference selection remain pending; constructor/guard tests are not MFA login.

`MFATOTPCompletionSessionFields` binds the full prospective original-primary
session into the TOTP completion command's `session.result` namespace before
fingerprinting. `MFATOTPCompletionSession` restores only that closed anonymous
completion profile; the original primary command remains distinct from the
completion command. Missing or mixed fields deny. Mapping never verifies a code
or supplies permission to persist a session: the actual native MFA owner must
check original opaque custody and the recorded same-transaction factor result.

The record codec and `OriginalSessionFields` now retain separate original
magic-link primary and TOTP completion metadata, with optional synchronizer
state, in explicit schemas9/10. Decoding rejects missing/partial factor data,
foreign primary linkage, changed remember policy and malformed scope digests.
This mapping is structural, not proof of successful authentication.

Append `MFAMigrationSource` after `MagicLinkMigrationSource` in the existing
session history to admit complete schemas9/10. It preserves legacy expressions
and records; upgrade all readers first because older binaries reject this
profile. Append `MFASigninMigrationSource` after `MagicLinkSigninMigrationSource`
in the existing issuance history to admit the closed factor-completion purposes
without creating another journal or changing previous rows.

Native password/TOTP and recovery-code completion/reference composition now
exercise this profile through real public journeys; the remaining MFA capability
set is unfinished. Applied migration bytes remain unchanged; installing these
extensions alone does not authenticate a factor or issue a session.

## MFA recovery-regeneration session effects

`NewPasswordActiveTOTPPrimarySource` supplies actual session/bearer/CSRF custody
for native authenticated step-up and regeneration. Original encrypted snapshot
restoration checks unchanged bearer/synchronizer possession without a new read
or renewed freshness. Native protected fences retain current directory,
credential, policy, factor, session and family authority.

`MFARecoverySessionEffect` is the sole session-write owner enlisted by native
regeneration. Install `MFARecoverySessionMigrationSource` in the selected
disposition migration history using the native session schema. The effect
revokes active subject sessions in bounded stable pages (maximum1024), retaining
command-bound original-source and disposition evidence in the same Work. Too
many sessions roll the whole mutation back. Its final check permits the source's
intentional revocation but requires exact original identity/version, no active
subject sessions and still-current primary authority. Recovery reads retained
effect evidence, not mutable current-session state. No caller pool, transaction,
goroutine or session revival is owned by this effect.

For selected factor rename or removal, `NewMFAFactorUpdateSessionEffect` borrows that same
bounded owner under the exact factor-update binding; it does not admit arbitrary
actions or select regeneration. Install `MFAFactorUpdateSessionMigrationSource`
after the base disposition v1 history. `PrepareFactorUpdate` and
`RestoreFactorUpdate` retain actual primary session/synchronizer custody under
the owner-generated keyed command. The source is intentionally revoked on
commit, not refreshed or replaced; outcome recovery requires no live cookie.
The same protected disposition admits exactly `factor.updated.v1` or
`factor.removed.v1`; removal must still be independently authorized by MFA's
actual recovery policy. Both revoke the complete bounded subject-session set,
not only the session that supplied the proof, and recovery never revives it.

Pending TOTP replacement uses the same primary owner through
`RestoreReplacementForURI`/`RestoreReplacementForConfirmation`, preserving the
original bearer and synchronizer while `ReadCurrent` obtains an actual native
session-authority observation. That observation expires within20seconds of its
read start; repeat checks/copies never reset it or extend original absolute limits.
Initiation preserves sessions. `NewMFATOTPReplacementSessionEffect` revokes the
whole bounded subject set only with successor activation in the same Work.
Install optional `MFATOTPReplacementSessionMigrationSource` v4 after the existing
selected disposition history; independently optional disable v3 is not required.
Recovery
authenticates the original retained disposition; it does not require a live source
cookie, disclose a new session or repeat revocation.

### Service expiry and OIDC termination owner effects

`AnonymousDisposalEffect.ApplyExpired` accepts only the closed service-expiry
command after actual kernel disposal. It revokes the complete guest set,
including empty/pruned sets; it does not authenticate an expired guest. Install
`AnonymousExpiryMigrationSource` last after the selected disposal/upgrade
histories. Its `Upgrade` flag must describe the already-installed history.

`NewOIDCEndSessionEffect` selects exact-source password-session termination in
the OAuth owner's existing transaction. `OIDCEndSessionFields` preserves the
original session and microsecond-exact deadline; floor finer clock precision,
never round up. Install `OIDCEndSessionMigrationSource` after single-session
revocation history. Apply, final Check and original Recover share the existing
session tombstone; siblings and family epochs remain unchanged. The protocol
owner still authenticates the cookie, verifies the issued ID-token hint and
current client/key/origin, and requires the protected OIDC audit plus
`session.revoked.v1` in that transaction. These effects enable no endpoint.

`OIDCEndSessionRevoked` is a bounded primary structural read, not authentication
or a renewable positive lease. `RequireNotRevoked` fences that disposition in
the selected native OAuth token Work. Only RP logout creates this disposition;
ordinary signout does not silently change existing grant policy. Recovery uses
retained original evidence even after source payload pruning, not active Get.
