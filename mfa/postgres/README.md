# PostgreSQL MFA authority (in development)

See [selected current-address email authority](email-current-address-authority.md)
for the exact self-user schemas admitted by the existing known-empty MFA fence.

## Discover retained TOTP step-up preparation output

Use `EraseUserAnonymizeTOTPStepUpOutputPage` inside a bounded primary
transaction for the exact pending `identity/mfa` admission. Install the native
factor verification subject index and both kernel
`UserAnonymizeTOTPStepUpOutputMigrationSource` phases, and upgrade terminal
replay readers before enabling cleanup.

Start with an empty `AfterProofID` and a limit of 1–64. The page discovers
originals from retained proof rows even when their signed records have
already been disposed; it reads neither signed records nor ciphertext. A
hold returns no progress. Roll back on any error and save the last proof
cursor only after commit. The step-up preparation, proof record and factor
are separate cleanup effects. Exhaustion does not acknowledge the MFA owner.

## Erase native MFA continuation scope after account anonymization admission

Install both steps of `UserAnonymizeContinuationScopeMigrationSource` after
the selected continuation history. Expansion changes no existing rows. Build
the subject index in the separate nontransactional step with a bounded
operator deadline. If the build is interrupted, confirm the index is valid
before enabling the eraser; remove an invalid build before retrying it.
Upgrade all consumers that verify historical password continuations before
enabling disposal, including password-primary cleanup and recovery. Keep the
forward schema on rollback; erased scope cannot be restored.

Call `EraseUserAnonymizeContinuationScopePage` in a bounded primary transaction
with the exact cascade and its frozen `identity/mfa` consumer selection. A
current hold returns no progress. The eraser checks canonical scope and the
committed original command before removing the bytes; it does not change
attempts, expiry, command lineage, or completion effects. Password origins
retain only a digest binding the original signed primary, policy, and factor
versions.
The retained association cannot authorize a fresh continuation or session.

Start with an empty `After` and a limit of 1–64. Roll back on any error and
advance `NextAfter` only after commit; the same last confirmed cursor resumes
at remaining material after an uncertain commit. Exhaustion completes only
this traversal and does not acknowledge the MFA consumer.

## Erase native active-OTP signed verification material

Install `UserAnonymizeOTPVerificationErasureMigrationSource` after the selected
native OTP proof/management history, with or without the separately selected
Disable history. This forward-only expansion changes only OTP record
nullability and installs irreversible history guards. It scans or backfills no
rows; a five-second metadata lock timeout fails instead of waiting indefinitely.
Apply the schema before selecting disposal and retain it on rollback. Material
cannot be restored. Disposal requires a committed original; terminal recovery
reads the original receipt without using pending verification evidence.

Call `OTPActiveStepUpService.EraseUserAnonymizeOTPVerificationPage` in a bounded,
caller-owned primary transaction with the original committed account cascade
scope and frozen `identity/mfa` selection. Exact admission and current hold are
locked before proof reads; a hold returns no cursor or effects. The original
service keys authenticate each present schema-2 OTP record and native tuple,
including historical factor-update and separately selected disable actions;
current allowed-purpose configuration does not reinterpret retained history.

Start with an empty `AfterProofID` and a limit of 1–64. Roll back every error;
retain `NextProofID` only after successful commit. Disposal clears only `record`,
preserving issuance, use markers and referencing effects. Fresh proof lookup
returns invalid proof; original verify recovery returns only its historical
outcome, never reconstructed credentials. Already-disposed rows are unchanged.
`More=false` ends only this traversal, not MFA cleanup or acknowledgement.
TOTP proofs, OTP sends, enrollment and login remain separate.

## Erase native factor material after account anonymization admission

Install the native TOTP and recovery histories. A trusted
cleanup caller can then invoke `EraseUserAnonymizeTOTPFactorPage` in its bounded
primary transaction using the original account cascade scope and the frozen
`identity/mfa` consumer selection. A current hold leaves the factor untouched.
Released pages revoke TOTP factors and erase the encrypted secret and replay
step without deleting the original factor record. When the optional management
history is installed, cleanup also erases the factor label. Other factor
methods and other accounts remain unchanged.

On the native OTP factor history, `EraseUserAnonymizeOTPFactorPage` revokes OTP
factors and clears their recipient references. It preserves original creation,
send and activation history. The optional OTP management label is cleared if
installed. Neither factor eraser enrolls or enables management.

Start with an empty `AfterFactorID` and a limit of 1–64. Roll back on any
error. After a successful commit, retain `NextFactorID` only as a traversal
cursor. An empty page or `More=false` does not confirm MFA cleanup; separate
recovery-code, continuation and other retained material still need their own
disposition. This operation neither acknowledges the MFA consumer nor
transitions the account to a terminal state.

## Erase native recovery-code material after account anonymization admission

Install the optional forward-only `UserAnonymizeRecoveryCodeErasureMigrationSource`
after the selected MFA history. It preserves populated code rows and makes an
erased digest an explicit, irreversible absence on a retired set. Existing
writers continue to store complete digests for live recovery.

In a bounded primary transaction, call `EraseUserAnonymizeRecoveryPage` with the
original admitted scope and frozen MFA selection. A live hold does no work. A
released call visits at most one set, retiring it and clearing code digests while
keeping original creation and consumption history, code count and key version.
It does not change the active-factor count or acknowledge any consumer. Start
with an empty `AfterSetID`, roll back on every error, and retain `NextSetID` only
after a successful commit. When `More` is false, this recovery-set traversal is
finished; broader MFA cleanup and account finalization remain separate.

## Enterprise OAuth 2.0 single-factor sessions

Use `ReadSSOOAuth2SigninFactors` to observe the selected existing account's
known-empty factor generation. Fence the same generation with
`RequireSSOOAuth2SigninFactors` in the exact original OAuth callback's Apply
and final checks. It first requires the kernel's OAuth-selected SSO account;
it does not accept an OIDC or social callback or initialize absent MFA state.

`ReadSSOOAuth2SessionFactors` and `RequireSSOOAuth2SessionFactors` retain that
original generation for reads and exact same-user session revocation. Only
single-factor `sso-oauth2` sessions with organization authority qualify; OIDC
and social OAuth profiles remain separate. Missing, enrolled or changed
authority denies. Provider, organization membership, session and policy fences
remain the responsibility of their existing owners in the same coordinator.

## Enterprise OIDC single-factor sessions

Read the known-empty factor generation with `ReadSSOOIDCSigninFactors` and
fence that same generation in `RequireSSOOIDCSigninFactors` through the exact
enterprise callback command. `ReadSSOOIDCSessionFactors` and
`RequireSSOOIDCSessionFactors` retain it for session reads and same-user
revocation. Missing, enrolled or changed authority denies. The session and SSO
owners still verify the provider, organization membership and session effects.

For opt-in first-login provisioning, install all three steps of
`SSOOIDCJITFactorMigrationSource` before selecting JIT. The source adds
alternate command provenance on the same factor row without replacing prior
signup purpose checks; the last step builds its unique index concurrently.
`InitializeSSOOIDCJIT` inserts the initial known-empty generation only for the
user this exact callback created. It never resets existing factor authority.

## Passkey primary with an enrolled independent TOTP

`PersistPasskeyContinuation` requires the exact original `PasskeyCommandID`
from the passkey Work and retains it through the canonical stored scope. Build
the child using the core continuation's `CapabilityPayload`; do not patch its
correlation afterward. Password/magic-link owners reject this separate origin.
Old stored rows omit the field and keep their original bytes and deadlines.

`RecoverPasskeyContinuation` supplies only the MFA participant's historical
vote in the exact passkey owner's borrowed recovery Work. Completed/revoked/
expired state does not erase original commitment. Missing rows vote noncommit
only to the sole coordinator; conflicting child, immutable scope or original
lineage stays unknown. It returns no credential and never authenticates a
factor, retries an assertion or renews a challenge. Keep original rows until
an owned retained-outcome mechanism replaces their recovery responsibility.

`RequirePasskeySigninFactors` fences a positive original factor generation and
an actually confirmed TOTP row in the exact registered passkey owner's
challenge-only signin Work. It requires the self-user, original command record
and `mfa.challenge.created.v1` zero-to-one lifecycle. Call in Apply and final
checks; propagate every error to abort. Empty, changed, pending or foreign state
cannot satisfy it. The existing single-factor/known-empty guards are unchanged.

This is a stored-authority guard, not passkey or TOTP authentication. The native
owner must verify the original UV assertion, bind browser and primary expiry,
create only the original MFA continuation/child, and complete the independent
factor before any session issuance. No password purpose is borrowed, factor is
enrolled, authority generation advanced or session produced by this function.

## Current-session additional passkey enrollment

`RequirePasskeySessionFactors` admits the selected native enrollment phases
from `passkey/postgres` only: `register-options.session-assertion-options-v1`,
`register-options.session-registration-options-v1` and
`register-verify.session-registration-v1` (all prefixed `identity.passkey.`).
Their exact creation lifecycles are respectively
`passkey.reauthentication.started.v1`, `passkey.registration.started.v1` and
`identity.passkey.create_credential`, each version 0 to 1. Call the guard in
Apply and final precommit checks and propagate every error to abort Work.

The guard locks the original verified passkey session's known-empty factor
generation, never initializes or adopts one, and denies active or changed MFA
state. The native/protocol owners still authenticate genuine UV, enforce current
session/CSRF and bind original intent and authorization expiry through all
phases. This prerequisite grants no authentication, enrollment or HTTP endpoint
by itself; password-proof and enrolled-factor profiles remain distinct.

For native single-factor passkey rotation, the same guard accepts only the
exact session-store rotation operation and the original session ID and
version. The caller must enforce the original session and RP/passkey
mapping, and recheck all current authority before commit. The guard does
not rotate any credentials or authorize another session.

The self-user locale preference writer may borrow this same guard only for
the exact native `identity.i18n.set` mutation. The write must retain the
original known-empty factor generation through Apply and final commit. This
does not authenticate the session, check CSRF, or expose a preference writer.

## Passkey-only signup authority

After real WebAuthn verification and kernel prospective account creation in the
original `identity.passkey.register-verify.signup-v1` Work, the native
`kernel.PasskeyRegistrationContributor` calls `InitializePasskeySignup`.
It uses `Work.PasskeyRegistrationUser`, so a current row, caller-selected ID or
missing factor state cannot substitute for this command's actual new account.
The initial known-empty generation is insert-only, with original command/purpose
provenance. It does not invent an email, password, factor or recovery method.

Call `RequirePasskeySignupFactors` in Apply and the final precommit check.
It repeats kernel creation/current-reference checks and locks that exact
initial factor generation and provenance. Missing, enrolled or changed state
denies without adopting another generation. Every error must abort the complete
native account/protocol/session transaction. Neither function grants signup
permission, WebAuthn assurance, session issuance or independent transaction
ownership. Work remains borrowed, serial and invocation-bound.

Append `PasskeySignupMigrationSource` after the factor-authority history and
selected historical magic-link/username successors. Previous migration bytes
and rows are preserved; no empty-factor backfill is performed. This storage
and owner seam alone does not expose a usable signup endpoint.

## Selected email-OTP disable

`NewOTPDisableService` reuses the existing native factor mutation coordinator
with explicit email-reset recovery and disable-purpose signed evidence. Select
`OTPActiveStepUpConfig.AllowedPurposes` to include `identity.mfa.disable` and
compose an OTP issuance owner with the same selected purposes. Empty purposes
preserve the original factor-update-only identity. Install
`OTPDisableMigrationSource` after OTP proof/management/removal history and the
existing session-disable effect history before accepting disable. No installed
migration bytes or TOTP profile are changed.

The supported profile has one active email-OTP factor. `OneFactor` preserves
unconfirmed OTP siblings and returns only their safe metadata; `AllFactors`
erases them. Both erase selected recipient references, retire selected recovery
sets, consume the original proof, advance factor authority and revoke sessions
with required events in the same Work. Recovery is original-command metadata,
not renewed proof, another recovery-policy decision or repeat erasure. No HTTP,
replacement, mixed-method active set or trusted-device profile is enabled.
All-target supports at most 63 retained pending siblings beside the active OTP
factor. Expired rows still in pending state count toward that bound. Overflow
rolls back all effects; it does not partially erase the selected set or skip old
rows. One-target retains untargeted pending history and recovery sets.

`RequireOTPSessionFactor` is the OTP-specific same-Work authority fence for
native session self-logout. It requires the actual session-revoke-one owner,
original enrollment/account versions and a still-verified matching recipient.
It reads neither a code nor an expired login continuation, grants no new MFA
action and never checks an OTP identity against the TOTP table. The session
owner must first fence directory, password credential and policy authority;
propagate any fence error so the existing coordinator aborts the whole command.

For explicitly selected verified-phone/password plus TOTP, the password owner
retains its distinct original primary and browser. `RequirePasswordSigninFactors`
and its method-bound variant admit only independent confirmed TOTP for that
phone origin, never the phone/SMS itself as a second factor. Apply
`PhoneContinuationMigrationSource` after the installed continuation history,
setting `UsernameSignin`/`VerificationSignin` to its actual predecessor selections.
Existing rows/checksums remain unchanged; an incorrect predecessor fails rather
than dropping an unknown constraint. This suffix does not compare passwords,
authorize another factor, issue a session or enable HTTP.

At initial phone-reset preparation, `TOTPFactorReader.SelectForPhoneRecovery`
selects the lowest immutable confirmed TOTP ID for the genuinely resolved
account and reads its encrypted snapshot. The existing recovery history supplies
the subject-keyed factor lookup. Freeze that exact factor in the canonical grant;
retry/completion uses `ReadForPhoneRecovery` for the original ID and must not
select another factor after withdrawal. Selection is structural custody, not
phone possession, factor verification or recovery authorization.

The bounded phone-password-reset integration reads the original confirmed
encrypted factor using `TOTPFactorReader.ReadForPhoneRecovery`; this is structural
custody, not recovery authorization, a fabricated login continuation or session.
`NewPhoneRecoveryTOTPVerifier` takes the existing secret-envelope service plus an
independent comparison key and positive retained key version. `Prepare` binds the
exact joint input or generated command and decrypts outside database locks. Its
exclusive original authority deadline must be microsecond-exact. Always defer
`PreparedPhoneRecoveryTOTP.Destroy`, including when execution never starts.
Copies share one-shot custody; verification moves the Secret under a short lock,
does SQL without that lock, and clears it on every return. Destroy waits for an
active bounded use outside the lock. A consuming phase must prepare afresh.

The exact native command retains `phone.reset.factor-id` (text),
`phone.reset.factor-version` (enrollment uint64) and
`phone.reset.factor-authority-version` (aggregate uint64), derived by the phone
owner from its verified original reset capability. `VerifyPhoneRecoveryTOTPAttempt`
accepts only the exact sealed input or generated command matching its prepared
custody through the registered `OTPAttemptWork` owner, never a generic feature;
its opaque, live-bound `Accepted` classification performs actual core TOTP
verification but never advances replay. Only an actual crypto mismatch/replay is
a false classification; stale or unavailable authority is an error. The OTP owner
alone decides/debits the existing SMS challenge budget. There is no MFA-specific
recovery budget, caller-writable successful-factor flag or scalar-step API.

The OTP reservation wrapper calls `RequirePhoneRecoveryTOTPReservation` and its
first protected check calls `RequirePhoneRecoveryTOTPApply` after primary/flow
admission, before challenge/lockout exclusions. Their exact live owner/command
checks lock current user, aggregate and encrypted factor without comparison.
`VerifyAndRecordPhoneRecoveryTOTP` independently rechecks the generated command
and current database time, verifies the original opaque code, then advances only
the internally verified replay step in the existing coordinator Work. Require its
opaque completion's `RequireRecorded` inside the same Apply immediately before
password effects. This rechecks the locks already acquired by the protected OTP
check and fences exact ciphertext, profile, enrollment, row, replay and authority.
The OTP owner's repeated commit check uses the actual opaque completion's
`RequireOTPApplyRecorded` to fence only its verified successor. Kernel-owned
`RequireFeatureOrigin` checks the exact same private Work and registered owners
before and after those current factor/time locks; no general retained Work
access is used. Ordinary `RequireRecorded` remains Apply-only. No decryption or
provider callback runs under those locks. The parent phone/password workflow must
still authenticate
the canonical reset capability, exact phone/pre-auth/OTP/attempt/risk binding and
current password authority and atomically commit all consumption, password/session
effects and replay. These helpers alone enable no reset service or endpoint;
unknown outcomes use the parent coordinator's existing original-command recovery.
Encrypted factor/enrollment storage and retained-factor behavior are unchanged.

`ReadPhoneFactors` supplies preliminary actual known-empty factor metadata for
the selected existing-account phone enrollment, replacement and removal profiles.
Freeze that positive generation as the `phone.factor-version` uint64 field in
the original command.
`RequirePhoneFactors` admits only the exact self-user `identity/phone/postgres`
owner's `identity.phone.send-verification`, `identity.phone.verify`,
`identity.phone.update` and `identity.phone.remove` native-v1 schemas under
`identity.phone` contract v1. Replacement sending additionally selects exactly
`identity.phone.send-verification.change.native-v1`, without attaching a new
identifier. Other schema aliases remain rejected. It rejects changed/missing
generation fields and unknown `phone.factor-*` variants. Acquire original account/session
locks first and call the guard in every protected admission phase, mutation and
final precommit check; its actual factor row lock lasts until Work closes.
Missing, enrolled, changed or corrupt authority denies without initialization,
weaker fallback, proof issuance or renewal of original validity. The selected
native owner must retain the original field through preparation and completion;
these seams do not themselves implement phone or OTP enrollment.

`RequireActionPrimaryFactors` supplies the selected known-empty-factor fence for
native username rename and organization ownership transfer. Freeze actual
`ReadPasswordSigninFactors` generations as `action-primary.actor-factor-version`
and `action-primary.target-factor-version` uint64 command fields. Rename is self-
only; transfer binds distinct actor and target. Freeze the bounded observations
before original intent. In every protected preparation stage that exists, and
at least in mutation and final admission, acquire user/credential locks in
canonical subject order before this guard. No separate preparation transaction
is required. It locks actual factor rows at their original versions;
first-factor activation, changed generation or unavailable state denies even
if the original password session remains live. No MFA-bearing transfer/rename
profile, proof issuance or factor initialization is enabled by this guard.

The same guard admits exact self-only `identity.passkey.register-options`,
`identity.passkey.register-verify` and `identity.passkey.update` operations from
the `passkey/postgres` contributor. Each retains its distinct `.native-v1`
schema and equal original actor/target factor generations. Update does not
select deletion or weaken active-factor denial; the passkey owner still proves
the exact signed action and applies metadata inside its sole protected Work.

Required-email username signup reuses `InitializeSignup` under the exact native
password contributor's `identity.username.signup`/`username-signup` v1 scope.
It requires actual account creation and original registration evidence in the
same Work; a caller-supplied user ID or missing state cannot initialize absence.
Append `UsernameSignupMigrationSource` after factor authorities and any selected
historical magic-link suffix. It preserves all old rows and purpose arms and
backfills nothing. Actual signin still reads/fences current factor authority;
this initialization is not a proof, MFA bypass or permission to issue a session.

`RequirePasswordSigninFactors` also admits the exact native
`identity.username.signin`/`username-signin` v1 password custody for known-empty
factor admission. The owning password contributor must lock and fence the
original generation through Apply and final commit. This does not enable a
username MFA challenge: nonempty, missing or changed factor authority denies.
The separate `RequirePasswordSigninFactorMethods` challenge path admits exact
username/TOTP-only custody, and `PersistPasswordContinuation` retains that
original action and immutable scope. Install `UsernameContinuationMigrationSource`
after password continuations, with `VerificationSignin` set only when that
verification-origin predecessor is installed. Mismatched history fails rather
than silently adopting or rewriting a constraint. These seams do not compare
passwords, enroll factors, issue sessions or enable another fallback method.

`PersistPasskeyContinuation` retains an explicitly selected UV-passkey primary's
original TOTP-only continuation during the exact protected native challenge
Apply. Its full frozen child scope, original primary command and current
confirmed factor generation must agree. The assertion owner still proves the
original browser, genuine WebAuthn result and primary expiry; this method issues
no capability or session and never renews attempts or lifetime. Install
`PasskeyContinuationMigrationSource` after the existing continuation history;
its password/verification/username/phone flags describe already installed
predecessors, not new authentication opt-ins. Default flags preserve only the
original magic-link origin alongside the newly selected passkey origin.

The post-registration-verification signin profile uses
`ReadEmailVerificationSigninFactors` and fences its unchanged generation with
`RequireEmailVerificationSigninFactors` in Apply and final commit admission.
Missing, nonempty, changed or corrupt primary state denies; nothing initializes
or infers an empty account here. This is a known-empty profile, not enrolled MFA
continuation or permission to downgrade a required factor.

The separately selected enrolled-TOTP profile uses
`ReadEmailVerificationMFAFactors` and `RequireEmailVerificationTOTPChallenge`.
`PersistEmailVerificationContinuation` accepts only its exact native owner and
retains the separately committed confirmation ID in the signed scope. Install
`VerificationContinuationMigrationSource` after the existing password-origin
continuation history, at a new permanent version. Legacy persistence methods
reject verification-origin scopes. These APIs do not authenticate the original
signup proof or issue a session; the capability/session/native owners must
authenticate that parent and repeat current checks in the sole transaction.

For TOTP-protected email change, explicitly set
`TOTPActiveStepUpConfig.EmailChange` and install
`EmailChangeFactorMigrationSource` after existing factor-proof history at a new
forward version. `NewEmailChangeFactorSource` borrows that selected issuer.
Its opaque admission authenticates exact original signed evidence; it is not
an authorization ticket. The registered email owner must call `Admit`/`Consume`
inside protected request Work and `CheckConsumed` on confirmation and final
checks. It must separately fence original session, directory, credential and
authorization policy. `Prepare` and `Restore` also take the consumer's frozen
original session: a password/TOTP or password/recovery source retains its own
factor enrollment and authority, even when step-up used a different factor.
Protected checks and scanner discovery validate both original factor bindings.
Reuse of the proof store/use marker is atomic with the
email mutation; no second store, automatic verification consumption or fallback
is provided. Zero/unselected configuration retains MFA-management-only purposes.

`ReadEmailOTPFactors` supplies only the actual known-empty factor generation
for pending-email OTP preparation. `RequireEmailOTPFactors` must fence that same
generation in the registered native OTP Send/completion Work. Missing, enrolled
or changed authority denies before code use; neither method initializes account
authority, grants a factor proof or weakens MFA. They borrow the existing pool
or Work and retain its cancellation/lock lifetime.

`RequireAdministrativeEmailFactors` fences both the actual human actor and target
at their independently retained known-empty generations inside the existing
email-removal Work. Acquire canonical subject locks first. Missing, changed or
nonempty authority denies; this API never initializes factors or grants a proof.

`RequireActionPrimaryFactors` also admits exact self-only organization archive/
restore under the `organization-lifecycle` schema and existing organization
participant. Freeze equal actor/target generation fields from one actual
known-empty actor read. It locks that one row, not an administrative target;
an enrolled, changed or missing generation denies without password-only fallback.
This guard does not implement organization lifecycle policy or effects.

`NewOTPFactorReader` reads confirmed owned OTP factors and their exact verified
recipients only under a real live OTP-enabled child grant. `Metadata` and
`Recipient` are original version/recipient custody, not code verification or
session permission. Protected sending/completion must repeat current account,
factor, identifier, policy, browser and absolute-time fences. Pending/revoked,
foreign, exhausted, stale or unavailable authority denies. Public OTP login
send/completion composition is supplied by the reference module for the selected
password-origin profile; constructing or reading this factor alone is not login.

## OTP factor storage under development

`FactorReferenceMigrationSource` follows existing TOTP/recovery history;
`OTPFactorMigrationSource` follows those references and the kernel identifier
history. Allocate permanent versions in the owned MFA namespace. Neither source
changes prior migration bytes or selects an HTTP feature. The shared namespace
contains immutable identity/method only, not verification or active-factor policy.
Per-method records and current native admission remain authoritative.

The forward reference migration backfills TOTP identities under table locks.
Existing TOTP inserts register the same identity transactionally. Recovery sets
retain their original TOTP default and gain a method-bound reference; generated
per-method references preserve factor-deletion restrictions without duplicating
the recovery store. New OTP recovery writes must explicitly select `factor_method`
`otp`. OTP rows bind exact identifier/verification versions; confirmation requires
attribution and revocation clears recipient references. None of this proves
possession of a code, recipient ownership, enrollment or authentication.

The migrations scan/backfill and acquire blocking DDL locks. Set bounded lock
and statement timeouts and plan headroom before adoption. Security-invoker
registration requires the native MFA writer's SELECT/INSERT privileges on the
new reference table; no privileged definer or runtime business callback is added.
Current local tests do not establish production-scale rollout or latency budgets.
`NewOTPEnrollmentConfig` and `NewOTPEnrollmentService` explicitly select native
pending enrollment without selecting a TOTP algorithm or generating its secret.
Supply the same actual `TOTPEnrollmentPrimarySource` port implemented by the
password primary adapter (including its cookie/CSRF variant), protected risk and
counter owners, keyring and coordinator/request-key configuration. The historical
port name does not create a second primary-proof authority. The constructor does
no IO and does not initialize unknown account factor state.

Call `Enable` with `FactorPolicy.Method="otp"`, a bounded recovery-code count and
`OTPEnrollmentSelection` containing an existing verified identifier ID and its
email/SMS channel. Native preparation freezes its versions; protected admission
locks/rechecks them. First-factor enrollment requires known-empty active-factor
authority and permits at most eight live pending TOTP/OTP ceremonies combined.
Primary proof use, pending factor, inactive recovery codes, audit and lifecycle
commit together. Only a fresh, error-free commit returns reveal-once recovery
material. Destroy each returned secret after its explicit delivery.

An identical retry preserves the original outcome and returns no recovery codes;
a known rolled-back command is not repeated under the same key. A new attempt
requires a new key and current admission. `RecoverEnable` takes the original
non-secret command scope and current result-access policy, not a password, code
or bearer. Changing recipient or configured counter namespace cannot restore a
retained original request. This pending service proves no OTP possession and
does not activate a factor or issue a session. Sending and confirmation are
separately selected below; OTP login and HTTP/reference remain under development.

### Native pending-OTP sending

Append `OTPSendMigrationSource` after OTP factors (selected MFA history versions
13/14/15 for factor references/factors/send attribution). Historical prefixes
remain unchanged. Select `NewOTPEnrollmentSendService` with the same
`OTPEnrollmentService`, password's actual `OTPEnrollmentSendPrimarySource`,
an `otp/postgres.NewMFAEnrollmentIssuer` and exact HTTPS origins. Initialize the
issuer's stable keys against installed OTP and delivery histories first.

To select an authenticated stored language, pair
`NewOTPEnrollmentSendServiceWithPreparedGeneration` with OTP's
`NewMFAEnrollmentIssuerWithPreferredLocale`. The sender freezes that selection
after native admission and risk, before starting code generation. Recovery
continues to use the original encrypted output. This pairing is only for
ordinary pending enrollment; it does not select replacement, active step-up
or login.

Call `OtpSend` with the pending factor ID, exact enrolled channel, idempotency
key, trusted caller/origin/network and `OTPEnrollmentContext` containing the
original session and synchronizer. The server assigns one command/challenge ID;
no recipient, expiry or command ID is request-selectable. Current original
primary, consumed enable proof, pending factor/recipient versions and protected
risk must admit before generation and commit. Unknown outcomes retain the
original command; retry cannot select a successor code or recipient.

Challenge creation, factor send attribution and encrypted delivery commit or
roll back together. A committed `StateQueued` is historical queue acceptance,
not provider delivery or confirmation. The actual delivery worker invokes the
selected sender separately. `RecoverOtpSend` takes original non-secret scope and
current result-access policy, never code, bearer or primary proof. Partial-login
sends, confirmation, OTP session completion and HTTP are not supplied by this
pending-enrollment-only service.

### Native pending-OTP confirmation

Select `NewOTPEnrollmentConfirmationService(sender,
OTPEnrollmentConfirmationConfig{Primary: primary, AttemptKeyVersion: version})`
with password's actual `OTPEnrollmentConfirmationPrimarySource`. The sender
supplies the same real OTP owner and exact origin allowlist. Install OTP's
`ConsumingMigrationSource` after its challenge history; retain the selected
attempt key and all original wrapping, session, enrollment and digest keys.

Call `OtpVerify` with a new command ID, the pending factor ID, actual delivered
code, original `OTPEnrollmentContext` and trusted caller/origin/network. The
client cannot choose a challenge, recipient, parent proof or authority version.
The service authenticates the committed original send's complete static root
and encrypted output from existing request/preparation custody. It retains one
random server-owned attempt in that same journal, never in another intent store.
Wrong submissions debit the real OTP budget once; exact retry replays history.
Changed same-command code or intent conflicts instead of creating another attempt.

Protected native primary/CSRF, factor, recipient, account and risk admission
precedes comparison and is fenced again after waits. Confirmation atomically
activates the pending OTP factor and its existing recovery set, advances factor
authority and finalizes OTP, audit and lifecycle effects. Activation failure
rolls those effects back and releases its original consuming reservation; the
charged admission remains historical and a released challenge cannot be reused.
An unknown outcome carries no enrollment metadata and requires original recovery.

`RecoverOtpVerify` accepts original code/proof/session-free scope with current
result-access authorization. It never compares, debits, sends, reactivates or
reveals a code. Successful confirmation returns historical enrollment metadata,
not a login session or step-up proof. Trusted-device requests and login-child
variants deny. This service confirms enrollment only. The reference module and
opt-in HTTP handlers supply the selected password-primary continuation, sending
and atomic session completion. OTP management, other channels and full release
qualification remain pending; enrollment confirmation never issues a session.

## Authenticated email-OTP factor rename

Select `NewOTPActiveStepUpService` over the actual OTP enrollment owner and
`otp/postgres.NewMFAActiveIssuer`. Its consuming `PurposeStepUp` policy is
separate from enrollment/login. Supply the actual native session primary,
allowed origins, retained attempt/signature keys and bounded TTL. Install
`OTPFactorVerificationMigrationSource` after the selected OTP histories.

`OtpSend` takes `StepUp` session/CSRF custody, the confirmed factor and an
idempotency key. Process delivery through the existing worker. `OtpVerify`
requires the exact original send, a new command and the delivered code, and
returns one signed `identity.mfa.factor-update` proof. It does not issue a session
or renew primary authentication. Wrong codes use the existing counted budget.

To select a stored language for fresh email delivery, use
`NewOTPActiveStepUpServiceWithPreparedGeneration` with the OTP owner's
prepared issuer. Preference selection follows protected admission and precedes
code generation. Exact retry restores the original output without reading
the current preference again. The ordinary constructor remains unchanged.

Select `NewOTPFactorUpdateService` with the same enrollment/step-up owners,
actual factor-update primary and session effects. Append
`OTPFactorManagementMigrationSource` and the selected session disposition
histories. `FactorUpdate(Rename)` requires that original proof, source session,
CSRF and optimistic inventory version. Proof use, label/version, account factor
epoch, session revocation and required events commit atomically. The old session
is no longer usable; a fresh password/OTP signin retains the renamed factor.
Use `NewOTPFactorManagementListReader` for its safe managed labels, optionally
including an independently selected TOTP management owner.

For sole-active email-OTP removal, explicitly select
`FactorUpdateConfig.RemovalRecoveryPath = authentication.RecoveryPathEmail` and
borrow `password/postgres.NewFactorRemovalRecoverySource` from a fully selected
reset request/completion owner. Append `OTPFactorRemovalMigrationSource` after
the installed OTP management history. `FactorUpdate(Remove)` takes the original
fresh action proof and optimistic version with an empty name. It fences current
usable email/password recovery, erases all three recipient references, retires
the factor's recovery set, advances factor authority and revokes sessions in
the same commit. Missing recovery or another active factor denies without
mutation. The caller must sign in again; recovery never creates a session.

Retries and recovery disclose historical outcome, not another proof or fresh
factor projection. Unsupported SMS, disable, replacement and HTTP
variants remain separate; no TOTP fallback or new transaction engine is selected.

## Native disable

`NewDisableService(enrollment, stepup, DisableConfig)` selects a distinct native
disable operation, not a factor-update alias. Provide real `DisablePrimarySource`,
session effects and the actual selected email-reset request/completion recovery
owner; both maximum ages are positive and at most five minutes. Missing, changed
or unavailable authority denies without fallback. Native calls own no private
transactions or new proof journal; the existing coordinator owns atomicity.

Install `DisableMigrationSource` at permanently allocated MFA version11 after
proof8/management9/removal10. Older histories and retained update receipts are
unchanged. Select the corresponding session-disposition v3 extension. One/all
are retained as distinct immutable request/effect scopes. All-target bounds older
pending enrollments before erasure, supporting at most63 pending siblings beside
the sole active TOTP, not arbitrary additional active factor methods. One-target
leaves untargeted pending factors and their recovery sets unchanged. Its fresh
result includes up to100 unexpired pending projections captured inside the same
protected transaction, excluding revoked history. Unknown/replayed outcomes
never return this snapshot. Safe metadata failure rolls back the mutation.
Any overflow or unsupported authority rolls back all effects.

## Opt-in staged TOTP privacy export

Register `NewTOTPPrivacyExportContributor()` as the `identity/mfa` staged V1
owner only for a native TOTP-only cohort whose writers have always tracked
the subject lifecycle position. Install the native factor, recovery and
factor-reference migrations before selection. Installing a position table
does not qualify an older or imported cohort. The contributor retains only
original opaque factor IDs, `totp` kind and actual UTC creation timestamps.
It rejects unsupported reference methods, mismatched native rows, missing
authority and over-limit history instead of omitting rows. It does not
provide trusted-device export or enable a worker on its own.

## Opt-in staged MFA factors privacy export

Register `NewMFAFactorsPrivacyExportContributor()`, or
`NewMFAFactorsDevicesPrivacyExportContributor()` to add the trusted devices,
as the `identity/mfa` staged V1 owner instead of the TOTP-only or
TOTP-and-device contributor, for a native cohort whose writers have always
tracked the subject lifecycle position. It exports every retained TOTP and
OTP factor and security-key enrollment with its opaque ID, kind (`totp`,
`otp` or `security-key`), actual UTC creation timestamp and the label its
holder gave it, empty when it has none or its label column is not
installed. OTP and security-key factors are read where their storage is
installed. A security key removed without a retained row exports nothing.
Recipients, secrets, credential IDs and public keys are never selected.
Unmatched rows, duplicate IDs and more than 100 rows fail instead of being
omitted. The existing profiles and their output are unchanged.

## Safe selected-profile inventory

`NewTOTPListReader(enrollment)` borrows the existing real TOTP enrollment owner
and its primary pool/read budget. Compose it with `mfa.NewListService` and the
actual session/authorization owners; the reader alone is not an access endpoint.
Install the existing factor/recovery histories. Listing creates no new schema,
transaction, journal or goroutine and selects no ciphertext, verifier or replay
counter. One bounded primary snapshot validates known authority and complete
active recovery sets before reporting unused counts. Initial set epochs retain
their existing interpretation; they are not equal to global factor generations.

This explicit TOTP-only profile has no trusted-device issuance or security-key
owner. Its empty device projection is not fabricated empty unsupported storage.
Unexpected active-factor inventory, incomplete code rows, missing authority or
overflow fail without a partial result. Labels and usage times not stored by this
profile remain absent. Full trusted-device/security-key support and release
qualification remain required by the complete MFA goal.

`NewOTPListReader(otpEnrollment)` selects both native OTP and TOTP metadata
from the OTP owner's installed shared histories, retaining the same complete-
snapshot bounds and aggregate checks. It includes unexpired pending and
retained revoked factors and counts only unused codes in active sets belonging
to confirmed factors of the matching method. No OTP destination or secret is
selected. `NewOTPManagementListReader(otpEnrollment, totpManagement)` additionally
reads the selected TOTP manager's stored labels; both owners must borrow the
same primary pool. `NewOTPTrustedDeviceListReader(otpReader, issuer)` explicitly
adds eligible safe native device IDs, expiries and versions to the selected
OTP/TOTP snapshot using the same metadata statement. Install the native device
issuance and revocation active-scope index first; the issuer and any selected
management owners retain their existing budgets. This does not enable device
authentication, OTP rename/removal or security-key inventory. The existing
TOTP-only and OTP-only selections remain unchanged.

## Native authenticated step-up and recovery replacement

The explicit confirmed email-OTP variant uses
`NewOTPRecoveryRegenerationService` with the original OTP enrollment/step-up
owners and an explicitly allowed `identity.mfa.recovery-regenerate` purpose.
Install `OTPRecoveryRegenerationMigrationSource` after the immutable OTP proof
and disable schema prefix; commit expansion and validation separately before use.
This shares the existing whole-set replacement transaction, not TOTP evidence or
an alternate verifier. See the [opt-in Reference profile](../../reference/MFA_OTP_RECOVERY_REGENERATION.md)
for composition, migration order and reveal-once ownership.

Compose `NewTOTPActiveStepUpService` over the actual selected enrollment graph
with the native current-session primary owner, exact allowed origins, fixed
comparison key/version and original-evidence Ed25519 signing/retained public
keys. It borrows the graph's pool, encryption, risk/counters and transaction
coordinator; it starts no goroutine or independent journal. Persist original
evidence using `FactorVerificationMigrationSource`. In selected reference
graphs this is MFA version8, preserving password-continuation version7.

`ActiveStepUpRateSource` reads original authenticated session/factor custody
without decrypting, comparing, consuming or issuing. Retain its exclusive
deadline. Protected verification compares the actual enrolled TOTP and commits
replay advancement, original signed evidence and audit/lifecycle together.
Original prepared ciphertext is reused on retry; terminal replay/recovery
cannot disclose proof again. Retain verification keys for historical evidence.

For admitted account anonymization, the step-up service exposes bounded signed
TOTP verification disposal while retaining original issuance/use history and
credential-free recovery. Its optional schema and reader-upgrade activation
order are described in [native TOTP proof disposal](USER_ANONYMIZE_TOTP_VERIFICATION.md).
It does not erase OTP proofs or acknowledge the full MFA consumer.

Compose `NewRecoveryRegenerationService` with that same step-up/enrollment
graph, the native current-session primary and the session-owned replacement
effects. Count is 1..64 and maximum proof age is positive, at most five minutes.
The service uses authentication's existing original-proof validator, then locks
and consumes actual stored proof use in protected Work. It retires all preceding
sets, installs independent random128/base64url codes, advances factor authority
and enlists bounded session revocation and events in one transaction. Neither
source reads nor retries renew proof/session timestamps. Only the fresh known
commit returns secrets; destroy them after delivery. Recovery is metadata-only.

The reference graph supplies native owners and migrations through
`MFAEnrollment.ActiveStepUp`/`.Regeneration`; HTTP remains separately opt-in.
These operations do not provide the remaining OTP, trusted-device, security-key
or administrative-recovery workflows, nor complete module release qualification.

Install `MigrationSource` with a permanent version in the `identity_mfa` migration
namespace after the kernel user and command histories. The source deliberately
does not backfill existing users as having no factors. An unmanaged schema fails.

The native password owner invokes `InitializeSignup` after genuine same-transaction
registration. Neutral collisions, foreign invocations and pre-existing users
cannot initialize an empty generation. Rollback removes the account and generation
together; retries use the kernel command journal, not an MFA retry journal.

`RequireEmailRecovery` runs only in an unchanged native reset invocation. It locks
the subject's factor authority until coordinator commit/rollback. Missing state,
active factors and stale expected generations deny. Completion must provide the
nonzero factor version authenticated by original issuance custody. Propagate all
errors to the coordinator; do not retain returned views outside Work.

`RequireEmailRecoveryRequestPreparation` selects known-empty state inside the
exact anonymous native request preparation. Generation then binds that version
into original issuance; final application calls `RequireEmailRecovery` with
the same version. Neither preparation nor retry initializes missing authority.

Future factor writers must lock this same root and increment its version while
applying required proof invalidation, session effects and audits. This initial
module does not provide enrollment writers, protocol verification, recovery-code
storage, session issuance or a complete reset service. Existing-account authority
reconciliation remains necessary before email recovery is available to them.

## Partial-authentication continuation storage

`ContinuationMigrationSource` appends the MFA continuation table after the
factor-authority history. It preserves prior migration bytes and does not
backfill or reset existing factor state. Continuations contain original scope
metadata and proof digests, never bearer credentials or plaintext factor secrets.

The native magic-link challenge owner calls `PersistMagicLinkContinuation` only
in its protected Apply invocation, after provisional primary consumption.
The stored subject, original primary proof, browser flow, immutable scope digest,
policy/factor generations and absolute times must match the kernel's frozen
challenge. Missing, empty or changed factor authority denies. Duplicate insertion
fails rather than resetting lifetime or attempts. Native current-method, browser,
account, risk and policy checks remain the invoking workflow's responsibility.

The coordinator commits continuation, primary use, exact child issuance, audit
and lifecycle together; a late failure rolls them all back. This storage API
does not authenticate factors, complete a continuation, deliver a challenge or
issue a session. Public MFA challenge/completion remains in development.

`ContinuationReader` restores exact original scope only for an already verified
child grant and current primary authority. It is read-only, bounded and uncached;
its result is not permission to complete MFA or issue a session.

## Encrypted TOTP storage

Append `TOTPFactorMigrationSource` after the existing MFA history with a permanent
new migration version. Pending enrollment, confirmed active factor and revoked
factor are distinct states. Active factors require confirmation; revocation must
erase encrypted custody. No users or enrollments are backfilled or activated.

`TOTPFactorReader` accepts a verified live TOTP-enabled child continuation and
restores one confirmed factor's immutable encrypted snapshot. Foreign, pending,
revoked or stale authority denies. `Metadata` is a version fence, not a proof;
`Envelope` and `EncryptionContext` expose only encrypted custody and its exact
versioned tenant/user/factor/enrollment/profile binding. Changing that profile
cannot decrypt the original ciphertext. Wrapping-key rotation preserves context.

The MFA service decrypts outside locked callbacks and owns transient plaintext
cleanup and opaque-secret destruction. The reader never verifies a code, spends
an attempt, advances replay, activates a factor or issues a session. Final native
completion must recheck the entire snapshot under its protected transaction.
Enrollment writers, the public completion service and session wiring remain
unfinished; installing this schema or reading ciphertext is not usable MFA.

Within the exact native counted-denial callback, `LockTOTPAttempt` acquires
account, factor-authority, continuation and factor locks in that order. It checks
the original browser scope, generations, absolute expiry and complete encrypted
snapshot. Decrypt before entering the callback; the native MFA owner uses
`VerificationState` and the original opaque code for bounded local comparison
and separately checks current policy and primary-proof authority. No provider
or application callback may run under these locks.

On actual rejection call `RecordTOTPAttemptDenial` and return
`MFAAttemptDenied`. Propagate every error: the sole coordinator commits the
shared-budget charge with denial audit and the original aborted command, or
rolls them all back. Exact journal replay precedes comparison; exhaustion
revokes the continuation without advancing successful factor replay or using
the child. These serial-use handles deny after return or charge. Correct code
must follow the independently protected successful-completion path; this
denial-only storage API never authenticates a session.

Within the successful protected Apply, `LockTOTPCompletion` accepts only the
unchanged original TOTP command and exact registered MFA owner, after provisional
child consumption. It takes the same authority and full-snapshot locks as denial
accounting. The native MFA service verifies the original opaque code against
`VerificationState` using its already decrypted owned secret, then calls
`RecordTOTPCompletion` with the resulting counter. A counter alone is not proof:
zero, foreign, returned and already-recorded custody deny. The store never verifies
a factor on the caller's behalf or authorizes a session from a scalar.

Successful replay advancement and terminal continuation completion spend one
shared attempt and persist together in this transaction. Success on the final
attempt records `Completed`, not `Revoked`. Original scope, remember policy and
absolute lifetime are unchanged. Propagate any error and invoke the original-
primary session owner in this same transaction; a later denial must roll back
factor replay, continuation, child and session effects. The kernel owns exact
retry/unknown-outcome recovery; this adapter creates no second journal.

The native session composition calls `RequireRecordedTOTPCompletion` with the
same locked handle, Work, exact owner and unchanged command after recording.
It verifies that this invocation actually advanced factor replay and completed
the original continuation, with unchanged authority and committed original
primary-command provenance. Zero, foreign, unrecorded or returned custody
cannot be replaced by scalar session metadata. Returned original scope and
pre-completion metadata are structural projections, not reusable proof.

`RequireTOTPSessionFactor` is the MFA-owned current factor fence for selected
native session logout. It requires the exact registered session participant's
live Work, original enrollment and factor generation, and locks the account,
factor authority and confirmed factor. It starts no transaction, reads no secret
and does not revive an expired child or renew session evidence. Directory,
verified identifier and policy fences remain separately mandatory. Public
reference integration exercises this owner with protected rollback and recovery.

`RequireMFAPasswordLocaleSessionFactors` selects only the existing native
self-owned locale preference mutation with an original completed password/TOTP
session. The locale owner still authenticates the original credential, checks
its CSRF and live directory, password, authorization and session authority, and
enforces the original deadline. Use the same factor fence in Apply and final
checks. It neither consumes a factor attempt nor changes the session.

`RecordMissingTOTPAttemptDenial` handles an authenticated missing/ineligible
factor candidate in the exact live native attempt callback. The native owner
supplies the original command-bound factor selection after browser, primary,
directory, recipient and policy admission. The MFA owner independently locks
and rechecks the account-wide factor epoch, original pending continuation and
that factor's eligibility within the account before spending the existing
shared budget. It does not accept an absence assertion or fabricated snapshot.
A now-confirmed factor, stale authority, corrupt confirmed record or outage
cannot be charged as absence; there is no successful verification/generation
arm. The coordinator commits the provisional charge with protected counters,
required denial audit and original terminal journal, or rolls them all back.

The owning MFA service must still verify the actual original opaque code before
recording, enforce primary/browser/current policy, and persist the original-
primary session in this same transaction. Positive native composition and its
session effect remain in development; a guard or mapping alone is not MFA login.

## Native factor label management

`NewFactorUpdateService` borrows the same enrollment and active-step-up owners,
real native primary source and enlisted session effect. It owns no new pool,
transaction, journal or goroutine. Positive primary/factor maximum ages are
explicit and at most five minutes; earliest original proof, primary and
authoritative observation expiry wins without renewal.

Install `FactorManagementMigrationSource` after the factor-verification history
and the selected session factor-update disposition suffix. MFA v9 adds a bounded
label and retained effects without modifying factor secrets or prior migrations.
The default profile supports confirmed TOTP rename. Optimistic versions,
current authority and one-time proof fences give one mutation winner; lifecycle
failure rolls back label, proof and sessions. An unknown commit acknowledgement
requires original-command outcome recovery, never proof or metadata redelivery.

`NewTOTPManagementListReader` explicitly borrows this selected manager to read
the new safe label. Base `NewTOTPListReader` remains compatible with the previous
schema. Neither reader infers authority from optional fields or reads secrets.

To additionally select removal of the sole confirmed TOTP, set
`FactorUpdateConfig.RemovalRecoveryPath` to `authentication.RecoveryPathEmail`
and borrow `password/postgres.NewFactorRemovalRecoverySource` from the actual
selected native reset request/completion service. The source checks verified
email and exactly one usable password reference under protected Work, retaining
current row locks. Missing, ambiguous, blocked or unavailable recovery denies;
there is no fallback or scalar assertion of recovery availability.
Install the optional `FactorRemovalMigrationSource` v10 suffix after v9.
Remove consumes the original factor proof, erases secret/replay material,
retires dependent code sets, advances authority to known-empty and revokes all
subject sessions atomically. Historical outcome recovery reads the retained
removal disposition, not today's mutable email eligibility. Unsupported recovery
paths and general multi-factor removal remain denied.

## Selected pending TOTP replacement

Set `FactorUpdateConfig.Replacement` to `TOTPReplacementConfig{RecoveryCodes: 10}`
(allowed count1..64). Nil preserves rename/removal configuration identity and
does not enable replacement. Install optional `TOTPReplacementMigrationSource`
v12 after the existing MFA history, without rewriting installed prefixes.
The supported profile replaces the sole active confirmed TOTP using its original
fresh factor-update proof, observed row version and actual recent primary session.
Password/TOTP and password/recovery source sessions retain their existing factor
fences through continuation; they do not fall back to single-factor admission.
The initial optimistic version must be at most `MaxUint64-2`, reserving both
initiation and retirement increments. Exhaustion denies before proof consumption
or successor creation; rename/removal retain their original one-step bounds.

Initiation consumes the management proof but does not advance factor authority,
retire old codes or revoke sessions. It creates one pending successor and returns
its recovery material once. Explicitly compose `TOTPReplacementContinuationConfig`
into URI and confirmation configuration, borrowing the same management owner,
native original-session primary source and replacement session effect. The
reference graph supplies these concrete owners; no caller-created enable record
or forged password proof is needed. URI disclosure remains one-use and confirmation
requires the pending successor's actual code, not the old factor's code.

Continuations retain the original session, proof, predecessor and parent-command
identity. They acquire an actual current authority observation bounded at20seconds;
copies never renew freshness. Original primary/proof age and enrollment expiry
remain absolute ceilings. Benign predecessor replay updates are accepted while
unchanged management authority is fenced; account blocking, revocation, factor
epoch change or unavailable authority denies. Confirmation atomically retires
old factor/code sets, advances the epoch and revokes every bounded subject session.
Historical recovery authenticates retained effects without reviving a session or
repeating URI/code delivery. Multi-factor/device/admin replacement is not provided
by this selected sole-TOTP profile.

## Native OTP-only signin admission

`ReadOTPSigninFactors` supplies preliminary known-empty state for the exact
native `identity.otp.signin`/`identity-otp-signin` v1 consume profile. Freeze the
original positive generation in encrypted native signin custody. The native
owner must call `RequireOTPSigninAttemptFactors` before comparison or charging,
`RequireOTPSigninReservationFactors` before reservation/rebind,
`RequireOTPSigninApplyFactors` during protected admission, and
`RequireOTPSigninFinalizeFactors` before finalization. Each accepts only its
exact live opaque phase and registered native owner; no general Work is exposed.
Supply the actual recipient authenticated by original custody, not the anonymous
flow identifier. Missing, enrolled, corrupt or changed factor state denies; the
same MFA row stays locked until the coordinator transaction closes. These guards
never initialize state, enable weaker-factor fallback, renew authority, or alter
historical recovery/release. Propagate every error to the coordinator.
