# Identity reference composition

The opt-in [ordinary team field profile](organization_team_fields.md) uses the
existing native original-key team owner for selected HTTPS create/update and
separate graph-guarded typed reads. Raw routes/lists and organization fields
remain unchanged; no team-field HTTP GET route is added.

The opt-in [HIBP current native policy composition](hibp_current_policy.md)
retains the existing configuration switch/drain owner while fencing observed
screening and assessment with actual native policy/configuration custody.

## Quick start

Run the [B1 clean-consumer walkthrough](examples/b1/README.md) to build the
ordinary `identity-baseline` command from a pinned public module, generate
private local configuration, apply native migrations to disposable PostgreSQL,
and serve the opt-in password/email/session graph over loopback HTTPS.

Its `exercise` operation registers an account, reads the captured verification
email, verifies the address, signs in, reads the authenticated session and logs
out. It also requires denial before verification, denial for a wrong password,
CSRF protection on logout and rejection of the saved session after logout.
Only the selected local sender captures mail; no account or credential is
pre-seeded. Valkey is not required for this PostgreSQL-only profile.

The walkthrough includes commands and the focused real-PostgreSQL
clean-consumer test. The complete configuration remains in
[`cmd/identity-baseline/graph.go`](cmd/identity-baseline/graph.go), which composes
public native owners through `ComposeStores`, `ComposeFeatures` and `NewServer`.
Other feature families remain opt-in.

## Select an active organization for one session

The [active-member read](organization_active_member.md) separately selects the
current session's membership projection without accepting a caller-selected
organization or user.

Use the ordinary single-factor password bearer profile and enable
`StoreConfiguration.Organization.ActiveSelection`. Apply the native
`identity/session/postgres` selection migration after the identity and
session base histories, and initialize the graph. The selected session
reader and signout both use current organization membership authority.
Set `Session.OrganizationSelectionHistory` to retain the installed migration
history if you later disable active selection.

Enable `HTTPOrganization.ActiveSet` and/or `ActiveGet` separately and
configure the shared safe rate limiter. An authenticated bearer can
`POST /v1/organization/active-set` with an idempotency key and
`{"organizationID":"<id>"}`, or use `null` to clear. A repeated key recovers
the original receipt; use `GET /v1/organization/active-get` for current state.
Configure native policy for active-set request admission and the target
organization, active-get on the current organization (or explicit absence),
and active-set receipt recovery for the exact session and own user. No
cookie, MFA, passkey or team profile is selected.

## Organization deletion and password consumption histories

`OrganizationConfiguration.Deletion` adds the `identity.organization.delete`
password purpose to whichever installed consumption predicate carries the
organization lifecycle purposes: the lifecycle step, or an anonymous-upgrade
or passkey password history that replaced it. User anonymization, self-service
deletion and security-key enrollment, when selected, stack their purposes after
it. Each of these suffixes records its predecessor's predicate in its own SQL,
so the order they are enabled in matters on an existing database:

- Enabling deletion after anonymization, self-service deletion or
  security-key enrollment is already applied, or enabling anonymous upgrade
  or passkey after deletion is applied, changes an installed history's SQL.
  `ReferenceMigrationCheck` reports `identity/password/postgres` as
  `MigrationIncompatible`, and `ReferenceMigrationPlan` refuses with a
  conflict, so no plan exists to apply (`ReferenceMigrationApply` also
  refuses an incompatible store with `MigrationApplyIncompatible`). No purpose
  is silently dropped.
- Such a store needs an explicit migration plan: apply the target selection
  to a fresh database and move the data, or prepare a reviewed plan that
  installs the later purpose's migrations against the live constraint.
  Selecting every needed feature before the first migration avoids it.

## MFA session record clock lead

When a session schema's last MFA record source is binding v9 (password OTP),
passkey MFA or trusted device, the catalog ends with the
`identity_session_mfa_clock_lead` history. Its three stages replace that
schema's session record CHECK with one that lets a factor's database-stamped
`VerifiedAt` trail the application-stamped primary proof and continuation by
`identity.MaximumStampLead`. A schema with security-key, phone-OTP,
organization-password or staged password MFA records does not get it, because
Reference installs no OAuth MFA after them.

Once applied, the clock lead freezes that schema's MFA record lineage:

- There is no down migration. The cutover drops or renames the record and
  continuation CHECKs that every record source names as its predecessor.
- Enabling any session record feature after the clock lead (passkey MFA,
  trusted device, security key, phone OTP MFA, organization MFA password)
  fails its migration. Reference refuses such a selection before any SQL
  runs: composing the catalog returns `InvalidInputError` with field
  `reference_mfa_clock_lead_frozen`, and the schema is unchanged.
- Rolling code back past the cutover is an outage. Earlier code requires the
  predecessor CHECKs at readiness and in its record migrations, so it cannot
  become ready against the frozen schema.
- The applied clock lead stays in the catalog from its installed CHECK even
  if the selection changes, and readiness runs
  `sessionpg.RequireMFAClockLeadSessionSchema`. A missing, wrong or replaced
  clock-lead pair reports `schema_incompatible`.
- A clock lead that stopped before its cutover, for example after a lock
  timeout between stages, also reports `schema_incompatible`
  (`sessionpg.ErrMFAClockLeadIncomplete`). Rerun the clock-lead migration
  with `ReferenceMigrationApply` or the native runner: every stage is safe to
  rerun, and readiness clears once the cutover has applied.

Select every session record feature the deployment will use before the
clock lead is first applied. A store that needs one later has no supported
in-place path today: apply the target selection to a fresh database and move
the data, or wait for a record source written to accept the clock-lead pair
(`session_record_binding_clock_lead_v1` and
`session_credential_continuation_clock_lead_v1`) as its predecessor.

## Close an admitted organization deletion

`OrganizationDeletionConfiguration.Closure` selects the deployment service
account that closes admitted deletions; its `Authorization` must allow that
account `organization.deletion.close` on the organization resource, and its
`EvidenceKey` seals the organization's own acknowledgement. The deletion
`Profile.Consumers` must name exactly the consumers this graph composes, as
`FeatureSet.OrganizationDeletionComposedConsumers()` reports them; each
admitted deletion freezes that manifest. No HTTP route acknowledges or closes
a deletion. A worker or Go caller runs
`FeatureSet.ReconcileOrganizationDeletion`, which runs every composed
consumer, records the organization's acknowledgement and closes the
deletion. A held or unknown legal hold closes as archived-held and keeps the
data. Otherwise the organization becomes a final tombstone: the slug is kept
for the tombstone lifetime, the name becomes `deleted`, and memberships and
role bindings are removed, so its former sole owner can be deleted.

The closure tables append to the `identity_organization_deletion` history as
step 6 and the frozen manifest and waivers as step 7, so an existing deletion
store applies them as native steps.

## Select an active team for one browser session

Select `Organization.Core.Teams` and `Organization.ActiveTeamSelection`
with the ordinary single-factor password-cookie profile. Apply the selected
session-owned team preference history through the native migration plan
before initializing the graph. Obtain `FeatureSet.Organizations` and call
`TeamActiveSet` with the original cookie, stored synchronizer, and explicit
rate admission.

To expose HTTPS, separately select `HTTPOrganization.ActiveTeamSet` with
ordinary-cookie `HTTPSession` trusted origins and the shared safe limiter.
Send `POST /v1/organization/team/active-set` with the original session cookie,
`X-CSRF-Token`, `Idempotency-Key`, and `{"teamID":"<id>"}` (or
`{"teamID":null}` to clear). Selection requires current compatible membership;
ambiguous team IDs do not choose an organization. Matching retries report the
current preference without reapplying the original change. Other sessions are
unchanged. This is a preference, not new authorization or session freshness.

## Read audit records as an investigator

Select `StoreConfiguration.AuditInvestigation`. Provision separate read-only
and append-only Audit PostgreSQL credentials, then supply their pools as
`ReferenceDependencies.AuditReader` and `AuditWriter`. Use a private local
custody directory for each server instance, a purpose-specific digest key,
and a bounded identifier-free alert handler. Keep each custody directory
across restarts and run the worker on the instance that owns it.

Use `FeatureSet.AuditInvestigation` with the original ordinary cookie
credential and call `AuditGet` with the tenant and opaque record ID. The
current policy must allow `identity.audit.get` for the exact `audit_record`
and `audit_event`. Separate `audit_field` decisions control `actor.id` and
`subject.id`; field decisions carry `identity.audit.event-type` in the
resource attributes. A missing, foreign, or hidden record gives no data.
Only a protected primary append acknowledgement permits disclosure.

After a failure, inspect `WorkerSet.AuditInvestigationRecoveryStatus` and
call `ReconcileAuditInvestigation` to append the original retained events
without reopening any read. The readiness signal clears after reconciliation.
If local retention itself was unconfirmed, an empty spool is not proof of
recovery; investigate the alert rather than treating that event as delivered.
For `AuditList`, apply the Audit PostgreSQL snapshot migration and grant
the audit reader `postgres.CommittedQueryPrivilegeSQL` in addition to
its ordinary read privileges. Use an inclusive UTC recording-time range
of at most 31 days. The reader pool must use the primary and permit lease
transactions. Authorize `identity.audit.list` on the tenant's
`audit_investigation` resource and grant event classes and fields separately.
Continue with the same tenant, original session, time range and limit (1–500). Records are
ordered by recording time and record ID; an empty page can still have a
continuation. A continuation expires after five minutes and cannot broaden
the original permission scope. Records that commit after page one appear
only in a new traversal; records removed by authorized retention stay removed.

Call `AuditSearch` for exact indexed filtering over the same snapshot.
Supply one or more predicate families and an ordered projection. Values
within a family are alternatives; nonempty families must all match.
`SubjectIDs` matches only canonical user subjects. `ResourceIDs` matches
the recorded resource target regardless of type; the service never infers
an affected user from the actor or from mutable records.

The `identity.audit.search` policy must authorize the tenant investigation
and each exact predicate before lookup: `audit_event` for event types,
`audit_search_actor`, `audit_search_subject`, and `audit_search_resource`
for the respective identifiers. Permission to learn whether an exact
predicate matches is separate from permission to return a field. Event and
`audit_field` grants govern the requested projection; a user target's
`resource.id` additionally requires its `subject.id` field grant. The
keyed query digest identifies the normalized query across pages without
recording predicate values. Search and List cursors cannot be interchanged.

To retain Search and List queries for a later export, enable
`AuditInvestigation.RetainInvestigationIntents` after applying Audit PostgreSQL
migration 11 and `auditpg.InvestigationIntentPrivilegeSQL` for the same
dedicated roles. Search then returns `InvestigationID` and its existing
`QueryDigest`; List returns the pair only when retention is enabled. Keep the
purpose-specific digest key stable across restarts. Independently selected HTTPS
routes expose the same pair as `investigationId` and lowercase-hex `queryDigest`.
A handle is neither an access grant nor a continuation cursor. The exact sealed
query and its protected access record commit together and use the same immutable
ID, so pruning the query cannot make its handle reusable. The query expires 24
hours after initial
database acceptance. The custody directory still retains only original
redacted access events; reconciliation cannot recreate a query or return
results. The retention role can prune expired queries independently of the
protected audit records. This does not enable export.

This selection alone mounts no HTTP audit reads and enables neither export
nor purge. For the HTTPS point lookup, explicitly select `HTTPAuditGet` and
the shared `HTTPRate` configuration. When another selected administrative
feature owns that quota, leave the audit lookup's quota options empty.
Send `GET /v1/audit/get?recordID=<encoded-id>` on the mapped HTTPS tenant
with the original ordinary session cookie. No body, authorization header,
idempotency key, or CSRF token is accepted. An authenticated, record-authorized
request consumes shared administrative quota before record lookup. Returned
identifiers use bounded string values, with an explicit redaction flag and
an empty value for each redacted field.

For HTTPS listing, explicitly select `HTTPAuditList` with the shared
`HTTPRate` configuration. Use `GET /v1/audit/list` on the mapped HTTPS
tenant with the original ordinary session cookie. Supply exactly one UTC
`from`, `to`, and `limit`; add the returned `cursor` only when continuing
the same traversal. The route uses the list policy and charges the existing
administrative quota only after native authorization. It is not enabled by
the native investigator or by selecting the separate point lookup.

For HTTPS search, explicitly select `HTTPAuditSearch` and the shared
`HTTPRate` configuration. Send `GET /v1/audit/search` with the original
ordinary session cookie. Supply singleton `from`, `to`, `limit`, and
optional `cursor`. Encode `fields` and each supplied predicate family
(`eventTypes`, `actorIDs`, `subjectIDs`, `resourceIDs`) as one JSON array
per query parameter, percent-encoded by the HTTP client. For example, the
unencoded `fields` value can be `["resource.id","actor.id"]`. The whole
URI must fit the configured request bounds. Use the same query when
continuing and treat the lowercase-hex `queryDigest` as an opaque
identifier. Search debits the same administrative quota as List and Get
only after native authorization. Neither native Search nor selecting
other audit routes mounts this endpoint.

### Download a retained audit investigation

Select `AuditInvestigation.Export` on the retained-query graph. Apply Audit
PostgreSQL migration 12 and provision `auditpg.AuditExportArtifactPrivilegeSQL`
using the Identity Work writer, the dedicated Audit reader and the retention
role. Configure the keyed admission and observation/recovery policy for
`identity.audit.export`, the protected retention policy version, allowed
reason codes, and original cookie synchronizer keys. Pass the original Search
or List investigation ID and digest to `AuditInvestigator.AuditExport`.
Read and close the returned stream. Each attempt rechecks the original read
and current export policy. A user-target `resource.id` still requires the
separate subject field grant. The existing Identity command commits encrypted
output with its protected access event; neither command receipts nor audit
payloads retain the exported bytes.

To enable transport, select `HTTPAuditExport` separately with trusted HTTPS
origins and the shared administrative quota. Send `POST /v1/audit/export`
with the original cookie, `Origin`, `X-CSRF-Token` and one `Idempotency-Key`.
Use the body fields `investigationId`, lowercase-hex `queryDigest`, `format`
(`jsonl` or `csv`), `maximumRecords` (1 to 10,000), `maximumBytes`
(1 to 67,108,864), `reason`, and optional `cursor`. The response is a raw
attachment with `Content-Length`, `Content-Digest`, `X-Audit-ID` and an
`X-Continuation-Cursor` only when the traversal can continue. To resume, use a
new key and the returned cursor before its original five-minute cut expires.
For retrying the same segment, use the same key and identical intent. The
stored segment inherits the original investigation expiry; retries cannot
extend it, and current grant loss denies even exact retries.
After the original cookie and CSRF proof are verified, a policy denial writes
protected evidence with zero output. If its append fails, the existing
investigation reconciliation path retains the denial without disclosing any
part of the export.

## Accept an online Audit retention policy revision

Select `StoreConfiguration.AuditRetentionPolicyAdministration` on the native
password/TOTP cookie graph. Supply a dedicated key namespace and policy that
authorizes the deployment target, the operation's keyed admission and the
original actor's command observation and recovery. Install the selected Audit
migrations and provision the native startup/online grants before enabling the
operator. Initialize the durable policy once with Audit’s startup store using
its separate startup credential.

Call `FeatureSet.AuditRetentionPolicyUpdate` with the original cookie and
CSRF, proposed durations, expected accepted version, reason, effective time,
and idempotency key. The result identifies the accepted revision and its
protected audit; future revisions remain inactive until the primary-clock
boundary. Retry the original request unchanged to recover the same receipt.
This selection alone adds no HTTP route, pruning, or automatic initialization.

For browser clients, also select `HTTPAuditRetentionPolicyUpdate` and the
shared `HTTPRate` configuration. Configure exact trusted HTTPS origins and
the shared administrative limiter with its redacted denial auditor. Reuse an
already selected administrative limiter rather than configuring a separate
one. The server exposes `POST /v1/audit-retention/policy/update` only when
selected. Send the original `__Host-` session cookie, `Origin`, the original
`X-CSRF-Token`, and exactly one `Idempotency-Key`. The JSON proposal contains
`expectedPolicyVersion`, `standardDuration`, `protectedDuration`,
`reason`, and `effectiveBoundary`. Write versions and durations as exact JSON
integers (durations are nanoseconds); use an RFC 3339 UTC effective time with
at most six fractional digits. A successful response contains only `policyVersion`
and `auditID`. Retry with the original key, custody and exact proposal. Each
authenticated attempt uses the shared administrative budgets, including a
retry; exhausting a budget does not create another policy revision.

## Seal an already leased privacy export

On Linux or Darwin, construct `NewLocalPrivacyExportSealer` with the native
worker store, staged-fragment reader, original contributor registry, private
local staging and archive roots, and the retained envelope key references.
Install the native worker, reservation, seal and publication migrations first.
The worker's `Seal` call reads every original captured contributor, stages
the portable JSON without writing plaintext to disk, and seals the exact
reserved ciphertext on the primary. Keep the same object ID and wrapping-key
version on retry. An already sealed object can only be recovered from its
authenticated existing bytes; missing or changed storage fails closed.

The caller can pass the acknowledged seal to `PublishObject` on the same
native store and lease. Sealing itself does not make an export downloadable.
If an interrupted installation only left its staging name, cancel the job and
retain the original object for cleanup; do not overwrite or invent a receipt.
No worker loop, route, erasure provider or contributor is enabled implicitly.

## Place or release a local archive hold

On Linux or Darwin, select `StoreConfiguration.PrivacyArchiveHoldAdministration`
on the native password/TOTP graph. Configure the private root shared by the
archive store, its retained export evidence keys, and allowed reason codes.
Apply the selected Reference migrations before using the direct-Go
`FeatureSet.PrivacyArchiveHoldAdministration()` handle. Preserve
`RetainPrivacyArchiveHoldHistory` when disabling an installed feature.

Authorize the exact hold place/release action on its `privacy_archive_hold`
subject and the matching request-admission route. Call `Place` or `Release`
with the current administrator's password/TOTP cookie and CSRF token, the
subject, expected hold version, reason, and idempotency key. Retry the same
intent with the same original session and key. Placement writes the durable
storage hold before changing the primary. Release requires the original
committed primary receipt and its exact still-current version before reopening
the storage fence. Release never makes an earlier export downloadable. This
feature does not register HTTP routes or perform physical erasure.

Set `StoreConfiguration.HTTPPrivacyArchiveHold` to opt in to `Place`,
`Release`, or both. The corresponding HTTPS routes are
`POST /v1/privacy-export/hold-place` and `POST /v1/privacy-export/hold-release`.
Send `userID`, `expectedVersion`, and `reason` as JSON with the original
administrator session cookie, its `X-CSRF-Token`, a configured `Origin`, and
the original `Idempotency-Key`. The response contains only `commandID`,
`holdVersion`, and `auditID`. Configure the shared PostgreSQL HTTP rate owner
and an audited administrator quota, or borrow the existing administrator
limiter. A receipt describes the original command, not the current hold state.

## Erase an archive denied by a released hold

On Linux or Darwin, explicitly set `EnableErasure` on the same
`PrivacyArchiveHoldAdministration` configuration and apply the selected
Reference migrations, including the native attempt history (3511). The
`FeatureSet.PrivacyArchiveErasure()` handle uses the same primary, private
root, and retained evidence keys as hold administration.

A trusted worker calls `ResumeHeldErasure` with the original export job,
object generation, and acknowledged release version. Pass its exact pending
request to `ApplyExportErasure`; use `ExportErasureStatus` or
`ReconcileExportErasure` after an uncertain result. Reconciliation checks
for absence without issuing another deletion. The worker does not accept a
filename, revive downloads, or erase an archive lacking an acknowledged local
release. Preserve `RetainPrivacyArchiveErasureHistory` when disabling an
installed feature. The caller owns scheduling and retry; no route or worker
loop starts implicitly.

For a subject that was never held, retain the original lease and seal. After
the published manifest expires, resubmit them to the native `PublishObject`
operation and read its exact scheduled request. Call
`PrepareInitialExpiredArchiveErasure` on that request before applying
deletion. Preparation checks the initial unheld primary version and creates
only its matching local fence; it cannot recreate a later released fence.
After an attempt has been recorded, use status or reconciliation instead of
preparing again. Neither operation extends the manifest's expiry.

## Opt-in HTTPS download for ready privacy exports

Construct `NewPrivacyDownloadHTTPFeature` with the native `PrivacyDownloadIssuer`,
the `PortablePrivacyDownloader`, and the shared PostgreSQL-backed secret limiter.
The two owners must use the same configured HTTPS origin and audience. Select
the returned `identity` feature on an `identityhttp.NewRouter`; omitting it leaves
both routes and their OpenAPI operations absent. This selection serves already
published archives. It does not configure export workers, retention, or erasure.

1. POST `/v1/privacy-export/download-capability-issue` with JSON fields `jobID`,
   `expectedVersion`, `audience`, the original fresh password-session cookie,
   exact `Origin`, and its `X-CSRF-Token`. Acknowledged issuance returns
   `capability`, `expiresAt`, and `version`; unused earlier grants are retired.
2. POST `/v1/privacy-export/download` with only `jobID` and `capability` in the
   JSON body, the same cookie and exact `Origin`. The one-use response is the
   original portable JSON. `Content-Length` and `Content-Digest` cover those
   plaintext bytes. Neither route accepts `Idempotency-Key`.

Do not treat an interrupted or ambiguous download as an unused grant. Obtain
a new capability for a later download; replay never returns the archive.

## Opt-in HTTPS status for the export owner

Construct a native `PrivacyExportStatusReader` with the same primary archive
configuration, fresh ordinary password-cookie profile and exact HTTPS origin.
Select `NewPrivacyExportStatusHTTPFeature` for status alone, or set
`PrivacyDownloadHTTPConfig.Status` to include it in the same contribution as
the downloads. Omitting both selections leaves status off.

GET `/v1/privacy-export/status?jobID=<jobID>` with the original session cookie
returns the retained version, job state, optional object state, contributor
receipts, and cleanup state. Use that version as `expectedVersion` when issuing
a download grant.
No CSRF token is needed for the read. An Origin header, if present, must match
the configured HTTPS origin. Status never grants download authority or starts
the export, cancellation or erasure worker.

## Opt-in HTTPS cancellation for the export owner

Install the bounded cancellation migrations and construct a native
`PrivacyExportCanceller`. Select `NewPrivacyExportCancelHTTPFeature` for
cancellation alone, or set `Canceller` in the status or download feature
configuration to use one contribution with the same shared rate owner.
Omitting the selection leaves cancellation off.

POST `/v1/privacy-export/cancel` with JSON `jobID` and `expectedVersion` from
status. Use the same fresh password-session cookie, exact `Origin` and
`X-CSRF-Token`. Do not send an `Idempotency-Key`. A successful response makes
the export unavailable for download and reports durable cleanup separately.
Repeat with current authority to recover the retained operation after an
uncertain response. A pending result does not delete or attest to erasure.

## Opt-in deployment invalidation

Select `StoreConfiguration.GlobalAuthorityAdvance` with the exact deployment
already selected by the primary identity graph, a distinct control-plane
journal partition, a provisioned operator service account and its dedicated
platform policy. Supply the immutable cleanup contract versions for
`postgres.GlobalAuthorityAdvanceConsumers`. Do not pass an application user,
tenant administrator, HTTP body or tenant policy as the operator's identity.

Plan and apply the added `identity_global_authority` history through the
existing `identity/postgres` owner before `FeatureSet.Initialize`. Initialization
checks the selected migration and existing authorization, audit and outbox
histories; it never applies them. Keep `RetainGlobalAuthorityAdvanceHistory`
when turning off an installed operator. No HTTP route or OpenAPI operation
is exposed, whether or not the native operator is selected.

`FeatureSet.GlobalAuthorityAdvance()` borrows the graph's lifetime. Its
`Advance` and `Recover` methods use authenticated operator context and return
the native scoped receipt. A committed advance denies old epochs on primary
admission; an already issued cache entry keeps only its original, unextended
validity bound. Cleanup is pending until its owners acknowledge it. This
operation does not retire signing keys or enable the stateless profile.

## Opt-in stateless compatibility issuance

Select `Session.Stateless` only for a separate, read-only compatibility
consumer. Set `session.StatelessCompatibilityRead`, issuer, environment, a
dedicated cookie policy, expiry/size limits, and independent signing and
wrapping keys. Leave `Source`, `Clock` and `Audience` unset: Reference derives
them from its native cookie-session reader. The offline cookie must not share
the name of any other application cookie, including the primary, companion,
flow, device or CSRF cookies. Bearer-only and account-selection profiles
cannot select this issuer.

After initialization, obtain the issuer from `FeatureSet.StatelessSessions`,
then call `IssueCookie` with the original browser session credential and
configured tenant. It reads
primary authority even if a companion or separate cache could admit an
ordinary read. Reference installs no migration, route or fallback for this
profile. The consuming application owns issuance transport and origin/CSRF
checks, and uses a separate verifier-only `session.StatelessSessionCodec`
with the same scope/key configuration and preloaded local authority snapshots.

After a committed deployment advance, new issuance against the old session
fails immediately. An offline verifier denies old versions when its local
snapshot advances. Until then, a disconnected verifier can rely only on the
original, unextended cookie expiry. Do not use compatibility credentials for
live bans, immediate revocation, protected mutations or shared-issuer authority.

## Opt-in native browser account sets

Select `Session.AccountSetHistory` to install the native membership and effect
tables. Set `Session.AccountSets` with one exact configured HTTPS password
origin, independent container digest keys, an absolute container lifetime and
the maximum retained accounts. Reference reuses the selected password-session
reader, CSRF keys, request keys, policy, counters and PostgreSQL pool.

After initialization, `FeatureSet.SessionAccountSets()` exposes guarded native
`Enroll` and `SelectActive` calls. They do not mount an HTTP switch route or
replace ordinary password cookies. Each original session keeps its own
authority and lifetime. Keep `AccountSetHistory` selected when disabling
`AccountSets` on an existing database; retaining history does not activate the
port. Handles retained across graph shutdown deny further calls.

To deliver the pending container cookie via password pre-auth, separately set
`HTTPPreAuth.AccountSetBootstrapKey` to a stable, dedicated seal key. This
selects only the named `password` method at the existing route, not a switch
route or a session credential. Remove the bootstrap selection as well as
`AccountSets` to disable the workflow with its tables retained.

Set `HTTPSession.AccountSelection` separately to expose the keyed HTTPS switch
for already enrolled original cookies. It uses the same exact password origin,
bootstrap seal, shared secret IP budget, and guarded native reader and command.
The route returns the selected slot without minting or replacing any cookie.
Keep the original caller slot on retries. This selection does not provide
browser enrollment or replace ordinary cookie admission, refresh or signout.
Turn it off before removing native account sets or their bootstrap selection.
Keep `HTTPRate.AtomicAdmission` selected after installing the atomic rate
history, including when disabling the account switch and all other consumers.

Set `HTTPSession.AccountSessions` together with `AccountSelection` to use the
same primary-selected original slot for reads and logout at the configured
origin. Confirmed logout revokes only the selected account. A subsequent read
does not fall back; the browser can explicitly choose a surviving own slot
using that slot's original synchronizer and the current set version. Keep
ordinary-cookie refresh unselected when enabling `AccountSessions`.

Set `HTTPSession.AccountEnrollment` in that selected profile to add the public
enrollment route. Open the password flow and sign in, then send the genuine
ordinary session and its stored synchronizer to `POST /v1/session/container/enroll`
with `joiningSessionID`, `expectedSetVersion: 0`, and an `Idempotency-Key`.
Use the returned slot and container ID for switching. For a second sign-in,
preserve the first assigned slot and its synchronizer, and present them as the
original caller alongside the second ordinary session and its synchronizer.
Enroll the current ordinary cookie before another sign-in replaces it. Only a
fresh committed enrollment delivers a slot cookie; retry never redelivers it.

Set `HTTPSession.AccountRebind` with `AccountEnrollment` to recover an original
slot after a lost response. Retry enrollment with the same key to observe the
original command outcome without a cookie. If it committed, send the original
container marker, still-held ordinary session cookie and its matching stored
synchronizer to `POST /v1/session/container/rebind` with only `sessionID` in
the body. This fresh check needs no receipt or key. It restores only the same
original session in its assigned slot without changing the active account or
renewing the session or container deadlines.

## Opt-in CAPTCHA for browser password sign-in

Use `ComposeStoresWithPasswordSigninCaptcha` to select native CAPTCHA
admission for verified-email browser sign-in. Install the selected CAPTCHA
migrations and authorize the native risk issue action before serving. Only
`HTTPPasswordSignin` mounts the route. Its existing password and original
browser-flow fields remain required, and the selected route adds a write-only
`captchaToken` field. The selected native service does not fall back to
ordinary sign-in. It verifies the bound response before password comparison
and consumes the evidence with session issuance; recovery does not call the
provider or disclose a replacement credential.

The profile requires current known-empty native factor authority. It does
not select MFA, bearer, username or phone sign-in. Co-selected signup CAPTCHA
must share the same schema and retained replay/evidence keys. Sign-in
localization and the OIDC logout sign-in synchronizer are separate sign-in
profiles; this constructor does not combine them.

## Opt-in CAPTCHA for password signup

Set `PasswordSignup.Captcha` to one bounded provider profile, its replay keys,
and a dedicated PostgreSQL evidence schema and encryption keyring. For
Turnstile, use `turnstile.Client.Observe` as `Issuer.Verify`; the caller owns
the client lifetime. Select the expected hostname and signup action at
startup. Leave `Replay.Policy`, `Issuer.Replay`, `Issuer.Executor`, and
`Native.Captcha` unset: Reference binds the profile to its existing counted
signup admission and native one-use evidence store. Keep HIBP screening
selected, with the same risk-policy version as admission.

For Google reCAPTCHA v3, assign `recaptcha.Client.Observe` and select the
`classic_siteverify` API, `v3` version and `standard` tier explicitly. Match
the replay profile to `classic_siteverify/v3`, and declare hostname, action,
challenge-time and score capabilities on the issuer. Set
`Issuer.ScoreThreshold` to the application's chosen minimum. The adapter
reports the score; the identity risk policy applies that threshold before
signup can issue a verification message. This is the classic v3 profile,
not reCAPTCHA Enterprise.

For hCaptcha Publisher/Pro or CaptchaFox Free, use the adapter's `Observe`
method with the `siteverify` API and the pinned profile revision `2026-08-11`.
Select `publisher_pro` / `siteverify/publisher_pro` for hCaptcha or
`free` / `siteverify/free` for CaptchaFox (issuer tier / replay profile).
Configure the site key and exact allowed hostnames. Declare hostname and
challenge-time capabilities only; leave action, origin and score bindings
unset. The original tenant, signup action and flow are still bound by the
local admission path. Neither adapter can prove a provider-side action.

Authorize the selected service actor for `identity.risk.captcha-issue`
only for the exact tenant and current anonymous signup flow, including the
original attempt and request bindings in the `identity.captcha.*` attributes.
This rule is also used for authorized evidence recovery; a provider response
alone is not admission.

Plan and apply the selected native migrations with the Reference deployment
workflow before serving. With `HTTPPasswordSignup` also selected, send
`captchaToken` only as the write-only signup body field. Keep the exact input
and original idempotency key when recovering an uncertain signup; do not
replace the token under that key. Exact committed replay doesn't recontact
the provider or send a second message. Do not log provider credentials,
tokens, or request bodies. Unselected signup and signin do not gain a
CAPTCHA requirement from this profile.

## Delivery receipts and reconciliation

`FeatureSet.RecordDeliveryReceipt` records a signed provider receipt and
`FeatureSet.ReconcileDelivery` queries an unknown provider outcome, both
through the native delivery owner. Bind the delivery's own subject kind: a
user-bound effect uses `UserID` and resource `identity.user/<user>`, a
flow-bound one (anonymous sign-in, verification, reset) `AnonymousFlowID` and
`identity.anonymous-flow/<flow>`; grant that resource to the provider service
account. Receipt key profiles (`Delivery.Enqueue.Receipts.Profiles`) must cover
every custody provider profile whose deliveries can be receipted, phone and
email alike: a receipt naming a provider version without a key profile is
refused.

## Opt-in operation hooks for signup and email OTP send

Set `StoreConfiguration.OperationHooks` to an `identity.HookRunner` and the
operations it covers: `PasswordSignupHookOperation`, `EmailOTPSendHookOperation`
or both. Each needs its owner (`PasswordSignup`, `OTP`) configured. The graph
hands the runner only to the signup and email OTP send services; hooks set
directly on a `Coordinator` configuration or on `PasswordSignup.Native.Hooks`
are refused.

Before runs once per new idempotency key, before anything is written. A
rejection answers `403 {"error":"rejected"}` with `commit_outcome`
`not_committed`; hook reasons are never sent to the client. A hook failure or
timeout answers `503`. After runs once on the returned outcome, including a
keyed replay (`Replayed`); its errors never change the response. HTTP rate
admission runs before Before, so a rejected request still consumes its rate
budget.

Email OTP send covers the sends through the email OTP send owner
(`FeatureSet.OTP`, the HTTP email sign-in send and its anonymous pre-auth
form). These are not hooked: the first-password OTP issuer, email verification
and email change sends, email OTP password reset sends, phone OTP sends and
username signup (`identity.username.signup`).

## Opt-in last-login method hint

Select `HTTPSessionConfiguration.LastLoginMethod` with a
`session.LastLoginMethodCookieCodec` that allows `password`. Use the same
origin and native cookie policy on the selected email/password signin and
the primary session HTTP configuration. Select and present the codec's
versioned notice in your application before enabling collection. This is a
backend feature; Reference does not render a notice or capture explicit consent.

A newly committed direct signin writes one separate host-local display cookie.
It can be read or compared before login; an active primary session and its
original synchronizer can clear it without logging out. See the
[session HTTP contract](../http/session/README.md#host-only-last-login-method-hint)
for the three requests. No database or cross-domain profile is selected. Omit
the codec to leave these routes and cookie unselected.

## Explicit-consent durable last-login method

Select `SessionConfiguration.LastLoginMethodHistory` and a
`SessionConfiguration.LastLoginMethod` policy containing the password method,
the app's privacy namespace and a versioned consent notice. The graph requires
the corresponding ordinary email/password cookie sign-in and current session
and synchronizer authority. Keeping the migration history selected is not the
same as enabling collection. This profile does not select MFA, phone, username
or bearer tracking, a notice UI, a hint cookie, or new HTTP routes.

After the graph is ready, use `FeatureSet.SessionLastLoginMethods()` to read the
current authorized user's preference or submit explicit opt-in, clear and
withdrawal with their original cookie and synchronizer. Keep the command ID and
correlation when retrying the same change. A successful sign-in records the
advisory method only after prior consent. Clear retains consent; withdrawal
deletes it. A historical command receipt never restores withdrawn consent or
authenticates a user. Stop displaying a read result at its exclusive deadline.

To also expose the [durable HTTP routes](../http/session/README.md#durable-last-login-preferences),
set `HTTPSessionConfiguration.DurableLastLoginMethod` with the application's
native request-key configuration. Use the ordinary original-cookie transport
and its exact trusted HTTPS origins, not active-account selection or bearer
transport. This does not enable the host-only hint. POST requests require the
stored synchronizer and the original idempotency key on retry; responses do
not return a cookie or refresh the session. Authorize the exact action for
the current user and, separately, its request-key mapping on
`identity.request-admission` with the action ID as the resource ID.

Install the selected history through the normal Reference migration workflow.
Before enabling it, ensure each role that moves users to a terminal status can
erase the selected tracking rows, as described in the
[PostgreSQL session storage guide](../session/postgres/README.md#optional-last-login-method-observation).
Keep installed history selected if disabling collection later.

## Opt-in session display enrichment

Set `StoreConfiguration.HTTPSession.Enrichment` to a
`sessionhttp.GetEnrichmentConfig` to expose selected, versioned display
fields on authenticated `GET /v1/session/get` responses. Supply a bounded
`session.SessionEnricher` and its display schema. The callback never replaces
the native session reader or authorization, and it runs only for an active,
rate-admitted read. Omitted configuration leaves responses unchanged.

See the [session HTTP contract](../http/session/README.md#opt-in-session-display-enrichment)
for the response shape, deadlines and omission policy. The callback must obey
its context and must not return credential or private authorization material.

## Opt-in browser session refresh

The [unified refresh profile](session_refresh_unified.md) separately selects one
native owner for completed password/TOTP and verified-email OTP sessions,
retaining each original method and lifetime.

With the native cookie password-login profile selected, set
`HTTPSession.Refresh` to the retained lookup key, current retained CSRF key
and readable CSRF cookie policy. Use the existing Reference migration
planner/apply flow before serving; it adds the owned rotation history
and checks it at readiness. This existing migration takes a session-table
write lock while backfilling token ownership. Budget a maintenance window
for populated stores.

Read `X-Session-Version` on an authenticated GET, then POST the exact
`expectedVersion` to `/v1/session/refresh` with the current cookie,
trusted HTTPS Origin and synchronizer header. A fresh confirmed rotation
replaces both cookies without changing the original absolute expiry or
remember choice. A separately selected positive session cache serves only
ordinary GETs; refresh reads the current session from PostgreSQL. Rotation
does not extend any retained predecessor cache admission. Refresh does not
auto-retry, issue a bearer, or turn an old login into fresh authentication.

When that refresh route and the matching native magic-link consumer are
selected, set `StoreConfiguration.HTTPMagicLinkSessionRefresh` to also
refresh sessions issued by verified-email single-factor magic-link sign-in.
The route, cookie scope, origin and synchronizer checks remain the same.
Refresh preserves the original magic-link assurance and absolute expiry;
it does not enable MFA, anonymous or other session profiles. Leave the flag
off to retain the original refresh behavior.

Set `StoreConfiguration.HTTPEmailOTPSessionRefresh` with that refresh route
and the matching native email OTP issuer to also rotate verified-email
single-factor OTP sessions. These two selections can be enabled together;
each session retains its own original authentication and the same absolute
lifetime. Neither selection enables phone OTP or MFA rotation.

Use `ComposeStoresWithPhoneOTPSessionRefresh` with that refresh route and
the native `PhoneOTPSignin` owner to rotate verified-phone single-factor SMS
sessions. The successor preserves the exact phone verification, original
absolute expiry and remember choice. Plain `ComposeStores` does not enable
phone rotation, even when email OTP refresh is selected.

Use `ComposeStoresWithPasswordTOTPSessionRefresh` with that route and the
native Password + TOTP owner to rotate its sessions. Rotation rechecks the
original confirmed factor without using another TOTP code or renewing the
historical proof, assurance, or absolute expiry. Ordinary password rotation
remains available. This selection cannot be combined with the other optional
refresh profiles above.

Set `StoreConfiguration.HTTPPasskeySessionRefresh` to refresh sessions from
identified, single-factor, user-verified passkey sign-in in the retained
password/browser graph. Select the matching native passkey issuer and common
session reader. The existing cookie route preserves the original RP and
credential binding, current factor fence, assurance and absolute lifetime.
Passkey refresh can coexist with explicitly selected email OTP and magic-link
refresh. It does not enable standalone passkey refresh, MFA, organization
sessions or credential continuations.

### Passkey sign-in CAPTCHA

Use `ComposeStoresWithPasskeySigninCaptcha` with the retained browser
passkey graph, its native OTP and delivery owners, and a bounded CAPTCHA
provider configuration. Apply the selected Reference migration plan first.
The existing passkey options call is unchanged. With `HTTPPasskey.Signin`
selected, submit the provider token as `captchaToken` together with the
original flow and signed assertion at `POST /v1/passkey/signin-verify`.
The token is write-only and is not part of registration or option requests.

The configured provider evidence is bound to the exact original flow and
assertion and consumed with the protected operation. If TOTP is selected,
completing CAPTCHA and the passkey still does not issue a session without the
required factor. Denial never falls back to passkey-only completion, and
recovering a prior result does not call the provider or disclose credentials
again. Ordinary `ComposeStores` keeps the prior behavior.

## Production OAuth preview callback

Use `NewOAuthProxyProduction` with a dedicated production PostgreSQL pool,
the native forward and authenticated start configurations, and the selected
provider and encrypted handoff codec. The production owner has no account,
identity mutation, or session service. Use its typed `Start` only from the
trusted preview integration, and disclose the provider authorization only
after the preview acknowledges binding the original browser.

Enable `HTTP` separately and mount `Handler` for the exact configured HTTPS
`GET /oauth2/callback/proxy`; register that same URI with the provider. Use
the shared provider callback limiter and a counted, audited evaluator with
`Policy.WithOAuthProxyForward`. `OpenAPI` describes only this selected route.
Without `HTTP`, there is no route or advertised operation. Never log callback
queries, provider responses, redirect headers, or encrypted handoffs.

Before serving, build `NewOAuthProxyProductionMigrations` with a migration
pool targeting the same dedicated database. Set `Schema`, `GlobalAuthorityID`
and `TenantID` to match production; set `HTTPRiskSchema` to the durable counter
schema only when selecting the HTTP callback. `Check` and `Plan` are read-only.
Set the explicit `Apply` policy and submit the returned plan with a deployment
command ID and idempotency key. Retry a pending or ambiguous apply using the
same request; inspect `Check` again before serving. Do not change applied
schema or bootstrap authority IDs, or use this owner to adopt manually
installed schemas. The native audit role preflight still applies.

This profile installs the kernel directory and command preparation, the OAuth
base and proxy custody, capability, audit, and root and identity outbox. It
does not require password, OTP, session, delivery or Valkey stores. The
preview deployment uses a different database and session owner; production
neither serves the preview landing page nor issues the preview session.

Run the proxy as a separate non-owner PostgreSQL login, not the migration
role. Grant access only to the command journal, proxy/capability custody,
native append-only audit, outbox and the selected HTTP admission tables. Do
not grant access to write identity users or create objects in their schema.
Directory admission locks the existing global and tenant rows with `FOR
SHARE`. On PostgreSQL this needs `UPDATE` on one column of each table: grant
only the corresponding ID column and enable row security. For this login,
allow reads and use an UPDATE policy with `USING (true) WITH CHECK (false)`
so the locks work but updates are denied. Do not give it owner, role-changing
or row-security bypass privileges. The [production runtime fixture](oauth_proxy_production_privileges_integration_test.go)
shows the tested grants and checks these permissions on the actual login.

## Preview-side OAuth sign-in

Select `OAuthProxyPreview` on the preview's existing `SocialOAuth.Signin`
graph. Use the same provider ID, version, issuer and client ID as production,
but the preview's original browser and linked account use the preview pool.
Apply the selected Reference migration plan before enabling traffic. The plan
appends preview binding storage without changing the existing OAuth history.

Set `OAuthProxyPreview.HTTP` to enable the `oauth-proxy` preauth method and the
exact `GET` and `POST /oauth2/preview/complete` browser handoff. Register that
HTTPS path on the preview, configure a distinct same-origin success path, and
use the existing signed device, flow and session cookie profile. This selection
does not expose a cross-origin API or replace ordinary social account linking.
Keep native preview selected and omit `HTTP` to disable its browser endpoints
without changing its migration history.

Within a process that owns both Reference deployments, use
`FeatureSet.StartOAuthProxyPreview` with the original preauth flow, trusted
deployment credential, browser cookie, trusted network and signed device ID.
It returns the provisioned provider URL only after preview Bind acknowledges
the original browser. Do not retry an ambiguous Start or redirect on a Bind
error. The Go bridge is not a cross-process endpoint. The provider returns to
production, and the preview landing sends the encrypted handoff back only
to its own origin. The preview's normal session read and synchronizer-bound
logout consume that session. Provider tokens never reach the preview.

### Live provider authority across deployments

For a deployment that hosts provider authority in the production database,
use `NewOAuthProxyProductionMigrationsWithProviderAuthority`. Apply its plan
before switching runtime configuration. On an existing static installation
it appends only the empty provider authority table. The table does not enroll
a provider or change any grants. Keep the expanded migration selection after
installation, including during a runtime rollback.

Use `oauth/postgres.NewProviderAuthorityOperator` with a separate authorized
pool to enroll the exact tenant and provider profile; the immutable profile
version and the live epoch are distinct. Create `oauth/postgres.NewProviderAuthority`
with a separate SELECT-only pool against the same authoritative primary and
schema. Pass that reader to `NewOAuthProxyProductionWithProviderAuthority`
and `ComposeStoresWithOAuthProxyPreviewProviderAuthority`. The in-process Go
bridge requires the same reader instance on both sides. Each runtime keeps
its own local transaction pool. Do not use a replica that can lag the write.

Both native and HTTP transports retain their existing independent selection.
Without the live constructors, the original static profile is unchanged.
The live profile intentionally rejects in-flight static handoffs: drain them
before switching or let their original lifetime expire. Missing registration,
authority outage and an invalidated epoch cannot release a handoff or preview
session credentials. Re-enabling the provider never revives an older handoff.
This checks authority; it does not delete pending custody.

### Retire a disabled provider's original proxy custody

For the production database, apply the history selected by
`NewOAuthProxyProductionMigrationsWithRetirement` before enabling the trusted
retirement caller. For preview, use `ComposeStoresWithOAuthProxyPreviewRetirement`
and apply the selected preview plan before initializing the feature set. Each
profile appends expansion and validation as versions 4 and 5. No existing
history changes, and the expansion does not rewrite existing rows.

Build one `oauth/postgres.NewProxyRetirementAuthority` with the separately
authorized production audit reader and the provider operator identity. Pass it
to `NewOAuthProxyProductionWithRetirement` and the preview retirement composer
alongside the shared live provider reader. The production callback pool does
not need audit read privileges. No HTTP handler or OpenAPI operation exposes
these calls.

Call `OAuthProxyProduction.RetireDisabledProviderOrigin` and
`FeatureSet.RetireDisabledOAuthProxyPreviewOrigin` with the exact retained
provider-disable change, original issuing command and flow. Each origin uses
its own retirement command and reports only its own committed result. Retry
the same command and inputs after an ambiguous result. A local commit erases
that origin's bearer custody without changing its original callback outcome.
It does not complete the provider-wide cascade. To stop retirement, stop
invoking the trusted methods and retain the expanded migration selection;
already erased material is not restored.

### Drain and acknowledge the configured proxy pair

This direct-Go operator is separate from the original single-target retirement
path. Install the two `OAuthProxyMaintenanceExpand` plans first:
`NewOAuthProxyProductionMigrationsWithMaintenance` for production, and
`ComposeStoresWithOAuthProxyPreviewMaintenance` for preview. These plans
preserve the existing prefixes and do not activate a fence.

Switch all production Start and preview Bind writers to the maintenance
constructors. Production uses `NewOAuthProxyProductionWithMaintenance`;
preview uses its maintenance store composer. Once every writer has switched,
plan and apply `OAuthProxyMaintenanceActivate` on each database separately.
The activated plan refuses to include unfinished expansion. Do not detach the
fenced writers or reuse the deployment/database bindings while work is pending.

Use `FeatureSet.NewOAuthProxyMaintenance` with the matching production owner,
existing provider operator and the two trusted local fence pools. Keep audit
and fence-write grants off the HTTP callback roles. The selected maintenance
runtime must read its actual local fence and read/write its drain checkpoint.
Admit the disable with `ApplyDisableCascade`, pass the same tenant, source
command, cascade and generation to `Seal`, and drive `StepProduction` and
`StepPreview` until each reports exhaustion. Only then can `Acknowledge`
record the pair's proxy cleanup. Retry the original selector after any
ambiguous outcome. The provider cascade remains pending and there is no HTTP
operator route or claim about external revocation.

## Request user anonymization

Select `StoreConfiguration.UserAnonymization` with the exact 28 consumer
contracts from `identity.UserAnonymizeConsumers()`, the administrative policy
ID, password proof audience and maximum age, retention policy version, and
maximum cleanup duration. Use the same `identity-self` authority namespace
for password signup and the authenticated session profile. Select native
password verification with a matching `identity.user.anonymize` target,
password/TOTP sessions, MFA enrollment, and the native Passkey adapter.
A graph that composes Passkey or SecurityKeys must also set
`UserAnonymizationConfiguration.WebAuthn`, and one that composes Passkey must
set `UserAnonymizationConfiguration.Passkey`; each takes the consumer's current
lifecycle acknowledgement key version and retained keys. Composition is
refused with `reference_user_anonymization_webauthn` or
`reference_user_anonymization_passkey` otherwise.

Apply the selected transactional Reference plan first. Then apply
`StoreSet.UserAnonymizationPasskeyMigrationSource()` using the native PostgreSQL
migrations runner in `UserAnonymizationPasskeyMigrationNamespace`. It holds
the passkey authority index and, with the passkey consumer, its checkpoint
table and subject indexes; the indexes are built concurrently outside a
transaction. With the webauthn consumer, apply
`StoreSet.UserAnonymizationWebAuthnMigrations` the same way in
`UserAnonymizationWebAuthnMigrationNamespace`. The selected graph will not
initialize if any migration phase is missing or incompatible.

Obtain `FeatureSet.UserAnonymization()` from the initialized graph. Call
`Prepare` with a new command ID, the target tenant/user, reason, and the current
administrator's password/TOTP cookie and CSRF token. Keep the returned command
unchanged through `VerifyPassword` and `Request`. The service reads the target's
current versions; application code does not query the schema. If the result is
uncertain, use `Recover` with the original binding and a currently authorized
administrator cookie and CSRF token. Recovery does not need the old proof.

For request-key retries, use `RequestKeyed` with the same tenant, target,
reason and idempotency key each time. The first attempt borrows the current
administrator's password and trusted network/device facts and does not return
the bound proof. A matching retry checks current administrator access and
returns the original receipt without another password verification. If the
native command has not yet started, a new attempt still needs the password.
Only the selected owner chooses retention and observes legal hold.

A successful request denies the target's local authority and opens a pending
cascade. It does not erase held records or report cleanup complete. Native
selection does not register an HTTP route.

Select `UserAnonymization.EnablePendingStatus` to let the current administrator
read that exact cascade. Apply the Reference migration plan for
`identity/postgres` before initializing the graph; this selects the existing
base owner-application history, without enabling an application worker.
Call `Status` on the same Go service with the original binding and a currently
authorized administrator cookie and CSRF token. The result reports the frozen
consumer contracts, the applications the identity owner has recorded, the
current hold, and whether the deadline has passed on the primary database.
Missing applications do not establish that work never ran. This read does not
change the receipt, imply erasure or terminalization, or register an HTTP route.

Select `HTTPUserAnonymization`, `HTTPRate`, and the existing pre-auth browser-device policy to expose
`POST /v1/user/anonymize`. Send the current administrator's ordinary cookie,
`Origin`, `X-CSRF-Token` and one `Idempotency-Key` header. The bounded JSON body
contains `userID`, a registered `reason`, and `password` on the first attempt.
Send the signed browser-device cookie on password attempts. A committed retry
may omit the password and device cookie. The backend verifies and consumes the
bound proof internally. The response includes the pending cascade and the
recorded retention and hold versions; clients cannot choose those decisions.

To run session payload cleanup, select `Session.RotationHistory` in the
transactional Reference migration plan and opt in with
`UserAnonymization.EnableSessionPayloadSweep`. Apply the plan before
initializing; this does not enable HTTP refresh. Keep `RotationHistory`
selected after installation even when disabling the worker. From the
initialized graph, obtain `FeatureSet.UserAnonymizationSessionPayloads()` and
call `Sweep` with the original receipt's tenant, target, cascade ID and
generation. Use a limit of 1–32. Repeat the same scope if work remains or the
commit result is unknown. A legal hold preserves the payloads. A drained
result concerns the payloads only: account-set memberships and retained
command evidence are separate, and the cascade remains pending.

For account-set membership cleanup, retain `Session.AccountSetHistory` and
select `Session.AccountSetAnonymizationHistory`. Apply the transactional
Reference plan first. Then apply
`StoreSet.UserAnonymizationAccountMemberMigrationSource()` with the native
PostgreSQL runner in `UserAnonymizationAccountMemberMigrationNamespace`.
That separate concurrent index must be ready before starting the selected
cleanup; keep its history selected if disabling the worker later.

Opt in with `UserAnonymization.EnableAccountMemberSweep` and obtain
`FeatureSet.UserAnonymizationAccountMembers()` from the initialized graph.
Call `Sweep` with the original cascade scope and a limit of 1–32. Repeat
the same scope for remaining work or an unknown commit. Held memberships
remain; surviving account sets keep their other members and advance their
version. No account-switching service or HTTP route is enabled by these
settings. A drained membership sweep does not complete anonymization.

For last-login preferences, retain `Session.LastLoginMethodHistory` and apply
the transactional Reference plan. Select `UserAnonymization.EnableLastLoginMethodSweep`
without enabling tracking. From the initialized graph obtain
`FeatureSet.UserAnonymizationLastLoginMethods()` and call `Sweep` with the
original cascade scope and a limit of 1–32. Repeat the same scope for
remaining work or an uncertain commit. Under hold nothing is read from the
preference table. A drained result covers preference rows only, not the
whole session consumer or cascade.

For the OAuth server consumers, select `UserAnonymization.OAuthServer`
whenever the graph composes any OAuth server schema, a retained
`RetainOAuthUserAPIKeyExchangeHistorySchema` included; startup refuses
either without the other. Both `oauth-server` and `oauth-server/oidc` sweep
every composed OAuth server schema and keep one checkpoint in the first of
them. After the Reference plan, apply each history from
`StoreSet.UserAnonymizationOAuthServerMigrationSources()` with the native
PostgreSQL runner under its own namespace: the checkpoint, and the read
indexes of installed device, pairwise and logout storage. From the
initialized graph obtain `FeatureSet.UserAnonymizationOAuthServer()`, repeat
`Contribute` for each consumer until it acknowledges, then call
`ApplyToOwner`. Keep the composed OAuth server schemas unchanged while any
anonymization cascade is pending: each consumer records at its first pass
whether the user had rows, so a schema added or removed mid-cascade is
either never swept or misreported, and a changed first schema moves the
checkpoint.

For identity/phone, install the phone verification history and
`postgres.PhoneAnonymizationMigrationSource`, then obtain
`FeatureSet.PhoneLifecycleCheckpoints(config)` from the initialized graph.
`ContributeLifecycle` erases the user's phone state for the exact original
command; identity/mfa must erase SMS factors first, or the call refuses
without writes. When any owner application is composed, `ApplyToOwner`
records the checkpoint (it reports `ErrUserAnonymizeCompletionPending`
before one exists) and `ApplicationStatus` reads it back.
Retired verification history stays pseudonymous until it is purged: the
deployment's scheduler must call `PurgeExpiredPhoneVerificationHistory`
per tenant with a limit of 1–1000, repeating while it returns the full
limit. Reference runs no background loop for it.

For retained session-update snapshots, select `Session.DeviceHistory` and
`Session.UpdateSnapshotAnonymizationHistory`. Apply the transactional
Reference plan, then apply `StoreSet.UserAnonymizationUpdateSnapshotMigrationSource()`
with the native PostgreSQL runner in `UserAnonymizationUpdateSnapshotMigrationNamespace`.
Upgrade readers before enabling irreversible disposal. Keep both history
settings selected when disabling the worker later.

Select `UserAnonymization.EnableUpdateSnapshotSweep` and obtain
`FeatureSet.UserAnonymizationUpdateSnapshots()` from the initialized graph.
Call `Sweep` with the original cascade scope and a limit of 1–32. Repeat
the same scope for remaining work or uncertain commit. If the result is
`awaiting-commit`, let the original command owner resolve pending history
before retrying. A legal hold preserves both snapshots without reading them.
Disposal retains the original command outcome and does not enable HTTP,
change rotation replay, acknowledge the session consumer or complete the cascade.

For retained session-rotation snapshots, keep `Session.RotationHistory` and
select `Session.RotationSnapshotAnonymizationHistory`. Apply the transactional
Reference plan, then apply `StoreSet.UserAnonymizationRotationSnapshotMigrationSource()`
with the native PostgreSQL runner in `UserAnonymizationRotationSnapshotMigrationNamespace`.
It installs the concurrent subject and unique predecessor indexes. Upgrade
readers before enabling irreversible disposal. Keep both history settings
selected when disabling the worker later.

Select `UserAnonymization.EnableRotationSnapshotSweep` and obtain
`FeatureSet.UserAnonymizationRotationSnapshots()` from the initialized graph.
Call `Sweep` with the original cascade scope and a limit of 1–32. Repeat the
same scope for remaining work or uncertain commit. If the result is
`awaiting-commit`, let the original command owner resolve pending history
before retrying. Held snapshots stay intact. The original committed outcome
and retired predecessor's family protection remain; no HTTP refresh route,
consumer acknowledgement or terminal user state is enabled by these settings.

For retained organization-selection snapshots, select
`Session.OrganizationSelectionHistory` and
`Session.OrganizationSelectionAnonymizationHistory`. Apply the transactional
Reference plan, then run `StoreSet.UserAnonymizationOrganizationSelectionMigrationSource()`
with the native PostgreSQL runner in
`UserAnonymizationOrganizationSelectionMigrationNamespace`. Keep both history
settings selected when disabling cleanup later.

Select `UserAnonymization.EnableOrganizationSelectionSweep`, obtain
`FeatureSet.UserAnonymizationOrganizationSelections()` from the initialized
graph, and call `Sweep` with the original cascade scope and a limit of 1–32.
Retry the same scope after remaining work or uncertain commit. If original
commands are still pending, let their owner resolve them before retrying.
Held snapshots remain intact. Disposal preserves the original command outcome
and digests, changes no membership or live session, and enables no organization
workflow, route, consumer acknowledgement or terminal state.

For retained SSO recovery-only session data, select
`Session.SSORecoverySessionHistory` and `Session.SSORecoverySessionAnonymizationHistory`.
Apply the transactional Reference plan first, then apply
`StoreSet.UserAnonymizationSSORecoverySessionMigrationSource()` using the native
PostgreSQL runner in `UserAnonymizationSSORecoverySessionMigrationNamespace`.
Upgrade readers before enabling irreversible disposal. Keep both history
settings selected when disabling cleanup later.

Select `UserAnonymization.EnableSSORecoverySessionSweep`, obtain
`FeatureSet.UserAnonymizationSSORecoverySessions()` from the initialized graph,
and call `Sweep` with the original cascade scope and a limit of 1–32. Repeat
the same scope for remaining work or uncertain commit. If original history
is pending, let its owner resolve it before retrying. Held data stays intact;
cleanup preserves the original outcome and one-use history. These settings
do not enable SSO enforcement or recovery routes, remove browser pre-auth
data, or acknowledge the session consumer.

For SSO recovery browser data, select `Session.SSORecoverySessionHistory`
and `Session.SSORecoveryPreAuthAnonymizationHistory`. Apply the transactional
Reference plan, then use the native PostgreSQL runner to apply
`StoreSet.UserAnonymizationSSOPreAuthMigrationSource()` in
`UserAnonymizationSSOPreAuthMigrationNamespace`. Upgrade all SSO browser
issuers and receipt readers before enabling irreversible cleanup. Keep both
history settings selected when disabling the worker later.

Select `UserAnonymization.EnableSSOPreAuthSweep` and obtain
`FeatureSet.UserAnonymizationSSOPreAuth()` from the initialized graph. Call
`Sweep` with the original cascade scope and a limit of 1–32. Both redeemed
and unredeemed flows are eligible, but unresolved or held data stays intact.
Retry the same scope for remaining work or uncertain commit. This does not
enable any SSO workflow or route, acknowledge the session consumer, or
complete anonymization.

For queued delivery to an admitted account, set
`UserAnonymization.QueuedDelivery` with trusted worker audit attribution.
Keep delivery state tracking enabled and retain the digest keys used by
earlier delivery intents. Apply the Reference migration plan for
`identity/delivery/postgres` first, then apply
`StoreSet.UserAnonymizationQueuedDeliveryMigrationSource()` with the native
PostgreSQL runner in `UserAnonymizationQueuedDeliveryIndexNamespace`.
The worker cannot run until the index is installed and the graph is ready.
To keep both histories without enabling cleanup, set
`UserAnonymization.RetainQueuedDeliveryHistory` and leave `QueuedDelivery` nil.

Trusted dispatch calls `FeatureSet.UserAnonymizationQueuedDelivery()` and
`EraseQueued` with the original admitted scope and a batch of 1–16. Holds
preserve the payloads. Repeat the same scope after remaining queued work
or an unknown commit. This stops local retries and erases eligible
ciphertext, not uncertain provider outcomes or anonymous-origin custody.
It adds no HTTP routes and does not acknowledge the delivery consumer or
finalize the account.

To retire the original queued verification message from native email/password
signup, explicitly select `UserAnonymization.QueuedDelivery.EnableSignup`.
The native password signup profile and its registration history must already
be selected; no additional migration or route is needed. Trusted dispatch
calls `EraseQueuedSignup` on the same worker with the original admitted scope.
Holds preserve the message. Erasure stops its retries while retaining the
original signup outcome and recovery evidence. It does not erase in-flight
messages or deliveries from other signup profiles.

To retire queued email/password-reset delivery, also select
`UserAnonymization.QueuedDelivery.EnableEmailReset` with the native password
reset profile. Apply the Reference migration plan first, then apply
`StoreSet.UserAnonymizationResetDeliveryMigrationSource()` with the native
runner in `UserAnonymizationResetDeliveryIndexNamespace`. Existing graphs do
not require this index. Trusted Go dispatch calls `EraseQueuedEmailReset`
with the admitted scope, an empty cursor and a limit of 1–16 origins. Continue
with `NextAfter` while `More` is true. Holds and errors do not advance the
cursor. The reset request and issued grant stay intact; no HTTP route,
provider action or delivery acknowledgement is added.

To retire queued existing-account magic-link messages, select
`UserAnonymization.QueuedDelivery.EnableMagicLink` with the native magic-link
request profile. Apply the Reference migration plan first, then apply
`StoreSet.UserAnonymizationMagicLinkDeliveryMigrationSource()` with the native
runner in `UserAnonymizationMagicLinkDeliveryIndexNamespace`. Trusted Go
dispatch calls `EraseQueuedMagicLink` for the admitted scope, with an empty
initial cursor and a limit of 1–16 origins. Continue with `NextAfter` while
`More` is true. Holds and errors do not advance the cursor. Messages counted
as `Unclassified` are left untouched, as are prospective signups and
in-flight deliveries. This does not acknowledge the delivery consumer or
finalize the account, even after the last page.

For native keyed password-signup output, select
`UserAnonymization.EnableSignupOutputErasure` on the existing password-signup
graph. Upgrade keyed signup replay readers before allowing dispatch. Apply
the Reference transactional plan; signup alone needs no password-change
index. Get `FeatureSet.UserAnonymizationSignupOutput()` after initialization
and call `Erase` with the original admitted scope. Hold preserves the output;
retry the same scope after an uncertain commit. This does not erase signup
input, receipt, verification delivery, or credentials. Disable dispatch and
keep the installed history with `UserAnonymization.RetainSignupOutputErasureHistory`.
If change-output history is already installed, retain that selection as well.

For native keyed password-signup input, keep `PasswordSignup` selected and
enable `UserAnonymization.EnableSignupInputErasure`. Upgrade every keyed signup
reader before enabling dispatch and apply the Reference transactional plan.
Signup input alone does not require the password-change origin index. Call
`FeatureSet.UserAnonymizationSignupInput()` after initialization and pass the
original admitted scope to `Erase`. A live hold preserves the original input;
successful disposal keeps the original browser's keyed recovery and replaces
the retained input with sealed recovery evidence. Retry the same scope after
an uncertain commit. There is no HTTP route, background job, or cascade
acknowledgement. When disabling dispatch, retain `PasswordSignup` and select
`UserAnonymization.RetainSignupInputErasureHistory` to keep installed history.

To dispose of generated output from an admitted account's committed keyed
password changes, select `UserAnonymization.EnablePasswordChangeOutputSweep`.
Upgrade all keyed password-change replay readers before allowing dispatch.
Apply the Reference transactional plan first, then apply
`StoreSet.UserAnonymizationPasswordChangeOutputMigrationSource()` with the
native runner in `UserAnonymizationPasswordChangeOutputIndexNamespace`.
The separate index builds concurrently; schedule it with an operator deadline
and budget for storage, I/O and WAL. If the build leaves an invalid index,
verify and remove that failed index concurrently before retrying. Do not remove
a healthy index while dispatch is enabled. To turn dispatch off while keeping
both migration histories, set `UserAnonymization.RetainPasswordChangeOutputSweepHistory`.

Get `FeatureSet.UserAnonymizationPasswordChangeOutputs()` after initialization.
Call `Sweep` with the original admitted scope, an empty initial cursor, and a
limit of 1–16 origins. Continue with `NextAfter` while `More` is true. Holds
and errors return no progress; on an uncertain commit retry the same scope
and original cursor. `Disposed` includes exact retries of previously disposed
outputs. The original password-change receipt, prepared input, replacement
record and credential remain intact. Exhaustion establishes neither password
consumer acknowledgement nor account completion. No routes or jobs are added.

To dispose only of the original prepared input, select
`UserAnonymization.EnablePasswordChangeInputSweep`. Apply the Reference
transactional plan for the shared request-key disposition history, then
apply `StoreSet.UserAnonymizationPasswordChangeInputMigrationSource()` using
the native runner in `UserAnonymizationPasswordChangeInputIndexNamespace`.
It is the same origin index as for output disposal; an existing native index
in that namespace is reused. Keep a single owner for the shared request-key
schema history. This does not select a SCIM service or the output worker.

Get `FeatureSet.UserAnonymizationPasswordChangeInputs()` and call `Sweep`
with the exact admitted scope and a limit of 1–16 origins. Begin with an empty
cursor and continue with `NextAfter` while `More` is true. Holds and errors
do not advance it. Input disposal ends initiating-key replay for that
original change but preserves the immutable mapping, generated output,
credential and authorized code-free recovery. Retain installed migrations
without dispatch using `UserAnonymization.RetainPasswordChangeInputSweepHistory`.

For a known password change interrupted after sealed preparation but before
execution acquired its claim, select
`UserAnonymization.EnablePasswordChangeUnclaimedInputRetirement` with the
original immutable `PasswordChange` profile and retained envelope keys. Apply
the Reference plan first, then run `StoreSet.UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationSource(ctx)`
in `UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace`.
Apply both native phases before initializing the worker. They add enforcement,
not an input scan or automatic cleanup.

Get `FeatureSet.UserAnonymizationPasswordChangeUnclaimedInputs()` and call
`Retire` with the exact pending cascade and original command ID. The worker
refuses that command permanently and erases its sealed input atomically.
Holds, other subjects and already-claimed commands do not change custody.
Retry uncertainty with the same scope and original. To disable the worker,
select `RetainPasswordChangeUnclaimedInputRetirementHistory` instead.
The committed-input sweep and Password acknowledgement stay separate.

To find originals without already knowing their IDs, also select
`EnablePasswordChangeUnclaimedInputDiscovery`. Apply
`StoreSet.UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationSource(ctx)`
in `UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace`
after the Reference plan. This reuses the native writer fence and concurrent
live-input index. Initialize after both histories are installed. Call
`Discover` on the same worker with an empty cursor and a limit of 1–16
mappings. Finish or retry each returned original separately with `Retire`
before advancing `NextAfter`. An empty page can still have more mappings
when the page contained already-claimed commands. A hold provides no
continuation and exhaustion never acknowledges Password cleanup. Retain the
discovery history without dispatch with
`RetainPasswordChangeUnclaimedInputDiscoveryHistory`.

For an original keyed change that retained output, never attached an
execution plan, and settled as an audited noncommit, opt in with
`UserAnonymization.EnablePasswordChangeAbortedCustodyErasure`. Keep the
original Password preparation configuration and retained keys. Apply the
Reference transactional plan, then the native unclaimed-input retirement
history above, then
`StoreSet.UserAnonymizationPasswordChangeAbortedCustodyMigrationSource(ctx)`
in `UserAnonymizationPasswordChangeAbortedCustodyMigrationNamespace`.
These histories do not enable unclaimed retirement, discovery, or the
committed-input and output sweeps.

After both new native phases are installed, get
`FeatureSet.UserAnonymizationPasswordChangeAbortedCustody()` and call
`Erase` with the exact pending cascade and original command ID. The worker
erases the original input and generated output
together while preserving the original audited noncommit. A hold or another
subject leaves them unchanged. Retry an uncertain result with the same scope
and original. To disable dispatch without losing guard history, use
`RetainPasswordChangeAbortedCustodyErasureHistory`.

To find unknown aborted originals, also select
`EnablePasswordChangeAbortedCustodyDiscovery`. Install the shared observation
fence and concurrent index with the
`UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationSource` above.
This does not select unclaimed retirement or unclaimed discovery. After
initialization, call `Discover` on the aborted custody worker with an empty
cursor and a limit of 1–16. Erase or retry each returned original separately
before advancing `NextAfter`. A hold exposes no continuation. Exhaustion is
not Password clearance, an acknowledgement, or account finalization. To keep
the observation history without enabling either discovery mode, use
`RetainPasswordChangeUnclaimedInputDiscoveryHistory`.

To dispose only of generated email-reset completion output, select
`UserAnonymization.EnablePasswordResetCompletionOutputSweep`. Apply the
Reference transactional output history, then run
`StoreSet.UserAnonymizationPasswordResetCompletionOutputMigrationSource()`
in `UserAnonymizationPasswordResetCompletionOutputIndexNamespace` using the
native concurrent runner. The transactional plan preserves the signup/change
output guard history; the separate password-change index and workers are not
selected. Retain the installed reset history without dispatch using
`UserAnonymization.RetainPasswordResetCompletionOutputSweepHistory`.

Get `FeatureSet.UserAnonymizationPasswordResetCompletionOutputs()` and call
`Sweep` with the exact admitted scope and a page limit of 1–16 origins. Start
with an empty cursor and continue with `NextAfter` while `More` is true. Holds,
errors and uncertain commits return no cursor; retry the original page. An
erased output is not reconstructed by an initiating retry. Use the native
`RecoverResetComplete` path with authorized proof-free recovery. This worker
does not acknowledge the password consumer, finalize the account, or add routes.

To dispose only of generated email reset-request output, keep the native
`PasswordReset` feature configured and select
`UserAnonymization.EnablePasswordResetRequestOutputSweep`. Apply the Reference
transactional plan, install the shared Capability index using
`StoreSet.UserAnonymizationResetDeliveryMigrationSource()`, then install
`StoreSet.UserAnonymizationPasswordResetRequestOutputMigrationSource()` with the
native runner in `UserAnonymizationPasswordResetRequestOutputMigrationNamespace`.
The transactional plan retains the phone output guard as a storage predecessor
without enabling phone dispatch or installing its origin index. The existing
Capability index is reused if already installed for queued reset delivery.

Get `FeatureSet.UserAnonymizationPasswordResetRequestOutputs()` and sweep the
original admitted scope in pages of 1–16 origins. Start with an empty cursor and
continue with `NextAfter` while `More` is true. On a hold or error, the page
does not advance; after an uncertain commit, retry the same scope and original
cursor. Original keyed replay, authorized recovery, and separate grant and
delivery custody are preserved. For a history-only rollout, use
`UserAnonymization.RetainPasswordResetRequestOutputSweepHistory`. Neither
selection enables an HTTP route, a job, or an account or consumer completion.

For durable email reset-request output cleanup, also select
`UserAnonymization.EnablePasswordResetRequestOutputDurableProgress` and apply
the additional Reference transactional history. Call `SweepDurable` on the
same worker with an empty predecessor initially and a page limit of 1–32.
After a lost commit reply, call `DurableProgress` and use the persisted cursor
as the next exact predecessor; a hold returns no cursor. The compatibility
`Sweep` does not update this history. To retain installed history without
durable dispatch, use
`UserAnonymization.RetainPasswordResetRequestOutputDurableProgressHistory`.

For native phone resets, independently select
`UserAnonymization.EnablePhonePasswordResetCompletionOutputSweep`. Apply the
Reference transactional plan before running
`StoreSet.UserAnonymizationPhoneResetCompletionOutputMigrationSource()` in
`UserAnonymizationPhoneResetCompletionOutputIndexNamespace`. This profile
shares the transactional reset-output history but does not select the email
origin index or email worker. Use
`UserAnonymization.RetainPhonePasswordResetCompletionOutputSweepHistory` to
keep the phone history without dispatch.

Get `FeatureSet.UserAnonymizationPhoneResetCompletionOutputs()` and call `Sweep`
for the exact admitted cascade, with the same bounded paging and retry rules.
The original authorized `PhonePasswordReset.RecoverPasswordResetComplete`
result survives output removal. The sweep does not activate phone reset
routes, acknowledge the password consumer or finalize the account.

For generated phone reset-request output, keep `PhonePasswordReset` selected
and enable `UserAnonymization.EnablePhonePasswordResetRequestOutputSweep`.
Apply the Reference transactional plan and the required origin-index histories
before dispatch. Also select `EnablePhoneResetRequestOutputDurableProgress`
on the same configuration to use `SweepDurable` and `DurableProgress` on
`FeatureSet.UserAnonymizationPhoneResetRequestOutputs()`. Start with an empty
predecessor and page in native text order, with at most 32 origins per call.
After a lost commit reply, read fresh progress before choosing the next
predecessor. Holds hide progress; the compatibility `Sweep` does not update
durable history. Retain installed history without durable dispatch using
`RetainPhoneResetRequestOutputDurableProgressHistory`. This does not erase
input, acknowledge Password, or finalize the account.

To retire one known, unclaimed historical phone reset-request input, first
select `PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance`
and apply the Reference migration plan for `identity/postgres`. Roll out the
provenance writer to every process while retaining the existing request-key
and envelope configuration. Then select
`UserAnonymization.EnablePhonePasswordResetRequestHistoricalInputRetirement`.
Apply the updated Reference plan and the required native phone origin and
committed-input histories first. Run
`StoreSet.UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationSource(ctx)`
in `UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace`
with the native runner. This installs the allocation cutoff, then the native
retirement guards. It does not erase existing inputs by itself.

Get `FeatureSet.UserAnonymizationPhoneResetRequestHistoricalInputs()` and
call `Retire` with the exact admitted cascade and original command ID. Retry
that same pair after an uncertain commit; a hold returns no disposition of
the original input. Exact retirement never enumerates inputs, acknowledges
Password, or finalizes the account. To remove the worker after cutover, use
`RetainPhonePasswordResetRequestHistoricalInputRetirementHistory` and keep
all writers on the provenance profile. No HTTP route or job is selected.

To **find** those historical originals, additionally select
`UserAnonymization.EnablePhonePasswordResetRequestHistoricalInputDiscovery`.
Apply the exact retirement history first, then run
`StoreSet.UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationSource(ctx)`
in `UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace`
with the native runner. The index is created concurrently. After initialization,
call `Observe` on the same worker with the exact admitted cascade, a zero
cursor, and a limit of 1–16. Finish or retry each returned original with
`Retire` before moving to `Next`. A page may be empty even while more rows
remain; a hold returns no progress. The cursor is in-process only. After a
restart, begin again at zero. To remove discovery while retaining its ledger,
select `RetainPhonePasswordResetRequestHistoricalInputDiscoveryHistory`.
Neither discovery nor retirement acknowledges Password or finalizes the account.

For **modern** provenanced but unclaimed originals, select
`UserAnonymization.EnablePhonePasswordResetRequestModernInputRetirement`.
Keep the provenance writer selected and apply the same prerequisites and
historical native history; this does not enable the historical worker. Then
run `StoreSet.UserAnonymizationPhoneResetRequestModernInputRetirementMigrationSource(ctx)`
in `UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace`
with the native runner. Its concurrent recipient index is nontransactional.
Initialize the graph and get `FeatureSet.UserAnonymizationPhoneResetRequestModernInputs()`.

Call `Observe` with the exact admitted cascade, an empty initial cursor, and
limit 1–32. A hold hides the page. Observe finishes its transaction before
returning; retire each returned original separately with `Retire` and reconcile
uncertain outcomes using the same scope and original before moving to
`NextAfter`. A page may contain no candidates and still have more rows to
inspect. Neither exhausting this scan nor retiring one original acknowledges
Password or finalizes the account. To remove the worker after cutover, select
`RetainPhonePasswordResetRequestModernInputRetirementHistory` instead.

Current password-verifier disposal has its own rollout. First select
`UserAnonymization.PreparePasswordMaterialErasureHistory` and include
`identity/password/postgres` in the Reference migration plan. Apply it to add and validate the
disposition guard while retaining the original verifier constraints. Then
clear that option, select `UserAnonymization.EnablePasswordMaterialErasure`,
and plan and apply cutover separately. The worker cannot run before cutover.
To disable disposal without rolling back schema, clear the enable flag and
select `UserAnonymization.RetainPasswordMaterialErasureHistory`.

Trusted Go dispatch gets `FeatureSet.UserAnonymizationPasswordMaterial()` and
calls `Erase` with the original admitted scope. Hold preserves the verifier;
retry the exact scope after an uncertain commit. The current credential ID
and version, original receipts, and prepared input and output are not erased
by this operation. It does not acknowledge the consumer or finalize the account.

Completed signed password sign-in payloads use a separate rollout. Select
`UserAnonymization.PreparePasswordSigninRecordSweepHistory` and apply the
Reference migration plan for `identity/password/postgres`. Then clear prepare,
select `UserAnonymization.EnablePasswordSigninRecordSweep`, and apply the
separate cutover. Install `StoreSet.UserAnonymizationPasswordSigninRecordOriginMigrationSource()`
with the native runner in `UserAnonymizationPasswordSigninRecordIndexNamespace`
before initializing the enabled graph.

Get `FeatureSet.UserAnonymizationPasswordSigninRecords()` and call `Sweep`
with the admitted cascade, an empty cursor and a page size of 1–16. Continue
with `NextAfter` while `More` is true. A hold or error does not advance the
cursor; after an uncertain commit, retry with the previous cursor to discover
the remaining rows. Original sign-in command receipts and session effects
remain unchanged. To disable dispatch without removing installed history,
select `UserAnonymization.RetainPasswordSigninRecordSweepHistory` instead.
This worker does not acknowledge the password consumer or finalize the account.

Retained password reauthentication records have separate opt-in history.
Apply the Password migration plan with
`PreparePasswordReauthenticationRecordSweepHistory`, then clear prepare, select
`EnablePasswordReauthenticationRecordSweep`, and apply the separate cutover.
Install `StoreSet.UserAnonymizationPasswordReauthenticationRecordOriginMigrationSource()`
with the native runner in `UserAnonymizationPasswordReauthenticationRecordIndexNamespace`
before initializing the enabled graph.

Use the direct Go `FeatureSet.UserAnonymizationPasswordReauthenticationRecords()`
worker with the admitted cascade, an empty initial cursor, and page size 1–16.
Only successful pages with `More` advance `NextAfter`; after uncertainty retry
the previous cursor. This scopes discovery to the original proof subject,
preserves the original result and consumption history, and acknowledges no
consumer. Set `RetainPasswordReauthenticationRecordSweepHistory` without
enable to preserve installed history without exposing a worker.

Non-final password MFA primaries have their own rollout. Select
`UserAnonymization.PreparePasswordMFAPrimarySweepHistory`, apply the
transactional password migration plan, then clear prepare and select
`EnablePasswordMFAPrimarySweep` in the same configuration. Apply the
separate cutover and install
`StoreSet.UserAnonymizationPasswordMFAPrimaryOriginMigrationSource()`
with the native runner in `UserAnonymizationPasswordMFAPrimaryIndexNamespace`
before initializing the enabled graph.

Trusted dispatch calls `FeatureSet.UserAnonymizationPasswordMFAPrimaries()`
and sweeps the original admitted scope in pages of 1–16. Holds and errors
return no cursor. After an uncertain commit, retry from the previous cursor.
The original browser can still recover its challenge metadata without a
proof or session. Keep `RetainPasswordMFAPrimarySweepHistory` when turning
the worker off. This worker does not acknowledge the password consumer or
finalize the account.

For MFA continuation scope cleanup, select
`UserAnonymization.EnableMFAContinuationScopeSweep`. On the compatible
Reference build, apply the transactional `identity/mfa/postgres` plan and
then install `StoreSet.UserAnonymizationMFAContinuationScopeIndexMigrationSource()`
with the native runner in `UserAnonymizationMFAContinuationScopeIndexNamespace`.
Both phases must be installed before initializing the selected graph. The
rollout does not erase existing data and is independent of the password
primary worker. If the concurrent index build is interrupted, resolve any
invalid index before retrying the native migration.

Trusted dispatch calls `FeatureSet.UserAnonymizationMFAContinuationScopes()`
and passes the original admitted scope to `Sweep` in pages of 1–64. Use an
empty cursor initially and advance only on a committed result. On a commit
error, retry from the last confirmed cursor. The worker respects the current
legal hold and preserves the original challenge history. It neither
acknowledges the MFA consumer nor adds an HTTP route or scheduled job. To
turn the worker off, clear enable and set
`RetainMFAContinuationScopeSweepHistory`; disposed scope is not recoverable.

For the other native MFA material, select
`UserAnonymization.RetainMFAMaterialCleanupHistory` in the mixed TOTP
administrator and OTP enrollment graph. Keep both active step-up owners
configured. Factor-management operations or their history are not required;
cleanup removes a factor label when that optional history is installed. Plan
and apply `identity/postgres` and `identity/mfa/postgres`
through Reference. The native expansions and three output validations commit
separately. The plan does not erase existing material. Upgrade compatible
native history readers and drain old recovery workers before enabling cleanup.

Set `EnableMFAMaterialCleanup` to obtain the trusted Go worker from
`FeatureSet.UserAnonymizationMFAMaterial()`. It exposes bounded
`SweepTOTPFactors`, `SweepOTPFactors`, `SweepTOTPVerification`,
`SweepOTPVerification`, and `SweepRecoveryCodes` operations. To sweep
generated output without original command IDs, use `SweepTOTPEnrollmentOutputs`,
`SweepOTPEnrollmentOutputs`, and `SweepRecoveryRegenerationOutputs`. Supply the
original admitted scope, an empty initial factor or recovery-set cursor, and a
limit of 1–64. Each page examines retained origins, including other creation
purposes; a page with no matching output can still have more origins to read.
Sweeping regeneration output does not erase recovery-code digests.

When you already have the original command ID, the existing
`DisposeTOTPEnrollmentOutput`, `DisposeOTPEnrollmentOutput`, and
`DisposeRecoveryRegenerationOutput` methods remain available. The worker
respects the current legal hold and returns only committed results. After a
commit error, retry the same original or last confirmed cursor. Keep history
selected when disabling the worker. This default material profile does not
discover replacement output.

To sweep replacement output without retaining original command IDs, select
`ComposeStoresWithMFAReplacementOutputCleanup` in the mixed TOTP/OTP native
replacement graph. First retain MFA material history and apply the separate
replacement output expansion and validation steps. New Reference-managed
installations use the non-rewriting TOTP marker migration. If you already
manage both native output histories independently, keep them unchanged and
select `UseInstalledOutputHistory`; startup still checks validated physical
guards. Do not switch a Reference-managed replacement history to that mode.

With material cleanup enabled, set `Enable` in the replacement-output
configuration and initialize the graph. Use `SweepTOTPReplacementOutputs`
and `SweepOTPReplacementOutputs` on the same trusted Go worker. Supply the
original admitted scope, an empty initial factor cursor, and a limit of 1–64.
Each page walks retained factor origins, not only matches. Advance only after
a committed result; on error retry the last confirmed cursor. A legal hold
returns no cursor or counts. Keep the chosen history selected when disabling
the replacement-output methods. Neither profile adds a route, scheduler, or
MFA acknowledgement; an empty page or absent output does not complete
anonymization.

TOTP provisioning URI output and trusted-device payloads are separate
optional partitions. Use `ComposeStoresWithTOTPProvisioningOutputCleanup`
with native TOTP enrollment, or `ComposeStoresWithTrustedDeviceOutputCleanup`
with native password/TOTP device issuance. Neither requires mixed TOTP/OTP
cleanup. Apply the Reference migration plan before initialization; for
trusted devices also obtain `StoreSet.UserAnonymizationTrustedDeviceOutputIndexMigrationSource()`
and apply it with the native runner in `TrustedDeviceOutputIndexNamespace`.
Choose the device disposal history that matches the installed issuance-only
or optional revocation history from the start. Don't switch these histories
after installation. If you already manage the complete native history,
select `UseInstalledHistory` from the start; initialization checks physical
readiness even when the migrations are managed externally. If you also use
signup, password-change, or password-reset output erasure, install those
older preparation-guard steps before the TOTP URI history. Reference rejects
applying them out of order against installed URI history, and refuses to
initialize if an externally managed step replaced the live URI predicate.

Select `Enable`, initialize, and obtain the corresponding
`UserAnonymizationTOTPProvisioningOutputs` or
`UserAnonymizationTrustedDeviceOutputs` worker. Call `Sweep` with the original
admitted scope, an empty starting cursor, and a limit of 1–64. Advance the
cursor only after success; after an uncertain commit retry from the last
confirmed cursor. Holds return no progress. Legacy consumed TOTP reveals
without an attributable original fail closed. Keep the chosen history
selected when disabling dispatch. Neither operation acknowledges MFA or
completes account anonymization.

For a known attached, denied TOTP enrollment with retained preparation
output, select `ComposeStoresWithTOTPAbortedEnrollmentOutputCleanup` with
native enrollment and user anonymization configured. Before initializing,
apply both planned native migration phases and upgrade terminal replay
readers. Apply any selected legacy signup, password-change, or password-reset
preparation guards first. If you already manage the complete native history,
choose `UseInstalledHistory` from the start. Disabling dispatch does not
remove the history or its physical readiness check.

With `Enable` selected and initialization complete, obtain
`UserAnonymizationTOTPAbortedEnrollmentOutputs`. If you already know the
original enrollment command ID, call `Erase` with the exact admitted cascade
scope and that ID. Otherwise start `Discover` with an empty cursor. When it
reports `More`, retain `NextAfter` only after every reported `Erase` succeeds
without `Held`; a page can advance even if it reports no originals. A `Held`
result means no change or progress. Retry an uncertain erasure with the same
scope and original before advancing.
Discovery covers the configured native TOTP owner; incompatible or ambiguous
custody fails closed and exhausting pages does not clear pending enrollments.
Neither operation needs the enrollment session credential, changes the
denied receipt, acknowledges MFA, or completes anonymization.

For native TOTP enrollment output retained before final attachment, select
`UserAnonymization.TOTPUnattachedEnrollmentOutputs` with
native enrollment and anonymization configured. This is separate from
attached-denial cleanup. Apply the planned expansion and validation before
initializing, after any selected legacy password output preparation guards.
Choose `UseInstalledHistory` from the start if managing both phases yourself.
Initialization verifies physical readiness even with `Enable` off.

With `Enable` selected, obtain `UserAnonymizationTOTPUnattachedEnrollmentOutputs`.
If the original command ID is unknown, call `Discover` with the admitted
scope, an empty cursor and a limit of 1–16. A hold returns no progress. Call
`Recover` for each returned original. A hold returns no receipt and a live
lease remains in progress. Once the original is known not committed, call
`Erase` separately with the identical scope and ID. Retry an uncertain
erasure with those same values. If any candidate remains in progress or its
disposition is uncertain, repeat the current discovery page. Retain `NextAfter`
when `More` is true only after all returned originals have been erased. The
sealed input, audited failure and credential-free receipt remain readable.
This selection mounts no HTTP routes. Page exhaustion and erasure do not
acknowledge MFA cleanup.

For authenticated TOTP step-up preparation, select
`ComposeStoresWithTOTPStepUpOutputCleanup` with native active step-up and user
anonymization configured. Apply the planned native expansion and validation
before initialization. Install any selected signup, password-change or
password-reset preparation guards first. If you already manage the complete
native history, select `UseInstalledHistory` from the start; initialization
still checks the physical guards. Retain the same history when disabling
`Enable`.

With `Enable` selected and initialization complete, obtain
`UserAnonymizationTOTPStepUpOutputs`. Call `Sweep` with the admitted scope,
an empty starting proof cursor and a limit of 1–64. No original command IDs
are needed. Advance only after a committed result; on an uncertain commit
retry from the last confirmed cursor. A hold returns no progress. The worker
clears retained preparation, not signed proofs, and does not acknowledge the
MFA owner or complete anonymization.

For committed password-origin MFA OTP input, use
`ComposeStoresWithMFAOTPInputCleanup` with native password OTP and the same
ordinary session schema. Apply the Reference migration plan, then obtain
`StoreSet.UserAnonymizationMFAOTPInputIndexMigrationSource()` and apply it
with the native runner in `UserAnonymizationSessionCacheMigrationNamespace`.
This is the same issuance index used by session-cache cleanup and requires no
cache. Select `UseInstalledHistory` instead if both native histories are
already managed outside Reference; initialization still checks the physical
storage. Keep the migration selection after disabling dispatch, and upgrade
terminal replay readers before disposing any input.

Select `Enable`, initialize, and obtain the worker with
`UserAnonymizationMFAOTPInputs`. Call `Sweep` from trusted dispatch with the
admitted scope, an initially empty cursor, and a limit of 1–64. The worker
discovers original commands from retained issuance receipts.
A hold returns no progress. Advance the cursor only after success, and retry
from the last confirmed cursor after an uncertain commit. This does not
acknowledge MFA or establish that all MFA material has been erased.

To erase expired in-flight message ciphertext, also select
`UserAnonymization.QueuedDelivery.EnableExpiredUncertain`. After the
Reference plan, install the separate
`StoreSet.UserAnonymizationExpiredDeliveryMigrationSource()` with the native
runner in `UserAnonymizationExpiredDeliveryIndexNamespace`. Existing
queued-only deployments do not need this index. Trusted dispatch calls
`EraseExpiredUncertain` on the same worker with the original scope. The
operation does not erase live payloads or settle a submitted or unknown
provider outcome. Keep `UserAnonymization.RetainExpiredDeliveryHistory`
selected to retain the schema after disabling the operation.

After selecting all eight cleanup workers and their histories, set
`UserAnonymization.SessionCompletion` with the current and retained evidence
keys. Apply the Reference migration plan and the required native indexes,
then get `FeatureSet.UserAnonymizationSessionCompletion()`. Call `Complete`
with the original admitted scope from trusted dispatch. A current hold or
remaining session data leaves it pending; otherwise `Status` and exact retries
recover the original acknowledgement. Preserve its signing key version for
as long as that history is needed. This is a Go worker only: the account
stays pending and the Valkey consumer is separate.

Select `SessionCompletion.EnableOwnerApplication` to install the separate
identity-owner migration. After `Complete` succeeds, call `ApplyToOwner`
for the same scope. `ApplicationStatus` and exact retries recover the original
owner record. Enabling this option does not run the application automatically
and does not finalize the account.

For native Valkey session invalidation, configure `Session.Cache` and select
`UserAnonymization.EnableSessionCacheInvalidation`. Apply the Reference
transactional plan, then apply `StoreSet.UserAnonymizationSessionCacheMigrationSource()`
in `UserAnonymizationSessionCacheMigrationNamespace` with the native runner.
From the initialized graph get `FeatureSet.UserAnonymizationSessionCacheInvalidation()`
and call `Invalidate` with the admitted scope from trusted dispatch and a batch
limit of 1–32. `Status` reports durable confirmed progress; repeat the same
scope after an unconfirmed outcome. The worker uses the same cache as ordinary
session reads. Legal retention does not preserve cached authority. There is
no new route or automatic worker. To enable the separate cache acknowledgement,
also select `UserAnonymization.SessionCacheAcknowledgement` with independent
evidence keys and apply the optional Reference migration. Call `Acknowledge`
after invalidation exhausts the exact original scope, then use
`AcknowledgementStatus` to recover the original sealed result. Neither call
applies the receipt to the owner or finalizes the account.

## User status administration

Select `HTTPAdminSessionList` with the native password/TOTP graph and
`HTTPRate` to mount `GET /v1/admin/session-list?targetSubjectID=…&limit=…`.
The selected admin policy must allow the current cookie session to read
that target. Follow `nextCursor` for the same target and audience. The route
does not accept a request actor, idempotency key, or CSRF proof. It returns
safe metadata for active and inactive sessions, never cookies or credentials.

Apply the selected session-label and paging-index history through explicit
Reference migration planning before enabling the route. The existing index
build is transactional; schedule it in a maintenance window on a populated
session store. The server does not apply migrations at startup.

Select `HTTPAdminSessionRevoke` to mount `POST /v1/admin/session-revoke`
with `{"userID":"…","sessionID":"…"}`. Send the original administrator
cookie, the selected sign-in Origin, and its `X-CSRF-Token`. Do not send an
idempotency key. A committed revocation returns `revoked: true` and the new
version; a missing or already-revoked target returns `revoked: false` without
a version. Other sessions and credentials are unaffected. Apply both planned
journal migration phases before enabling the writer.

Select `HTTPAdminSessionRevokeAll` independently to mount
`POST /v1/admin/session-revoke-all` with `{"userID":"…"}` and the same
cookie, Origin and stored synchronizer. A committed request returns
`revokedCount` and a new `subjectVersion`, even when the count is zero.
It invalidates only that user's sessions, across audiences; it does not
change other credentials or the user's global authority version.
Use the shared administrative quota when enabling both routes. Apply the
separate session-set history explicitly; on a populated store, the
Reference index build requires a maintenance window.

### Ban and unban

Select `StoreConfiguration.UserStatusAdministration` on the native password
and TOTP graph. Configure the status policy, registered ban reasons, redaction,
retention, and exact pending-consumer contracts. Use
`FeatureSet.UserStatusAdministration()` for direct `AdminUserBan` and
`AdminUserUnban` calls. The original ordinary cookie credential and stored CSRF
proof identify the administrator. Authorize both the exact target operation and
request-key admission in the graph's current policy.

Pass the target's current status and authority versions and an idempotency key.
A retry with the same key and intent recovers the original result; changing the
target, versions, reason, or expiry conflicts. Ban commits the status change and
records pending cleanup. Unban permits fresh authentication; it does not restore
old sessions or complete a pending cleanup cascade. This direct selection does
not mount HTTP routes.

To mount `POST /v1/admin/user-ban`, `POST /v1/admin/user-unban`, or both, select
`HTTPUserStatusAdministration` and `HTTPRate`. Configure exact mapped HTTPS
origins. If a co-selected feature already owns the administrative quota, leave
the status quota settings unset to borrow it. Each request uses the original
ordinary cookie, `X-CSRF-Token`, and exactly one `Idempotency-Key` header.

Ban accepts `{ "userID": "…", "reason": "…" }` and optional UTC `expiresAt`
with at most six fractional digits. Unban accepts `{ "userID": "…",
"expectedVersion": 2 }`; use the target's current aggregate version. The first
admission captures the internal versions. Exact retries reuse those versions
and do not renew authority or complete pending cleanup.

`Suspend` and `Restore` mount `POST /v1/user/suspend` and `POST
/v1/user/restore` on the same quota and session profile. Suspend takes the ban
body; restore takes the unban body. Restore lifts only a suspension and unban
lifts only a ban.

`UpdateAdmin` mounts `POST /v1/user/update-admin` with `{ "userID": "…",
"expectedVersion": 2, "fields": [{ "name": "…", "kind": "string", "value":
"…" }] }`, 1 to 64 fields. Set `UserStatusAdministration.UpdateAdmin.Schema`
to the exact schema registration writes, normally
`PasswordSignup.Native.FieldSchema`; registration and administrative updates
must share one immutable schema. A batch with any field the administrator may not write is
refused whole.

`Create` mounts `POST /v1/user/create` with `{ "schemaVersion": 1, "fields":
[…] }`, 0 to 64 fields, over `UserStatusAdministration.Create` with the
same schema rule. Clients never choose the ID: the server derives it from the
request key's CommandID with `CreateUserIDKey`, so an exact retry returns the
original user. Rotating `CreateUserIDKey` changes that derivation, so a retry
of a key first used before the rotation returns 409 and creates nothing; use
a new key after rotating. Before rotating, settle every in-flight key: retry
it until it returns its committed user or a definite failure. Use a value
that no other configured key in the graph shares.

**Authorization:** administrative creation and password signup both authorize
the catalog action `identity.user.create`. Administrative creation presents an
authenticated user subject and signup a service-account subject. Write the
creation policy to branch on subject kind: admit user subjects only through
your administrative rule, and service accounts only through your signup rule.

`Get` and `List` mount `GET /v1/user/get?userID=…` and `GET /v1/user/list`
over `UserStatusAdministration.Directory`, a `UserListConfig` with its own
random cursor key. Both use only the original administrator cookie with a
fresh TOTP, without a synchronizer or idempotency key, and charge the shared
administrative quota once before the read. Get returns one 404 for an unknown
user, a user outside the mapped tenant and a target the policy refuses. List
takes `status` (comma-separated, 1 to 16), `limit` (1 to 100), an optional
`cursor` and an optional `identifierKind` with `identifier`; refused users are
omitted from the page. A cursor is bound to the administrator it was issued
to. Known residual: pages advance over refused rows, so an administrator who
pages the whole tenant can infer how many users the policy hides from them,
though never who they are.

## Impersonation

For an explicit no-approval profile, set `Impersonation.Policy` with
`impersonation.NewPolicyWithoutApproval`. Reference selects the same native
grant owner and its forward-only v12 migration history. Apply migrations
before use; schedule a maintenance window for populated stores. The selected
authorization service must permit Start for the current administrator, exact
target and scope. No implicit or empty policy selects this profile.

`HTTPImpersonationDirect` opts into direct `POST /v1/impersonation/start` and the
companion child-only Stop. Supply the existing ordinary administrator cookie,
stored CSRF value, trusted origin and idempotency key. The Start JSON body
contains `targetID`, `reason`, `durationSeconds` and `scope`. It takes no
grant ID, version or approval count. Enable `HTTPRate` and reuse the shared
administrative quota; if no other feature owns it, set `AdminNamespace`,
`AdminKey` and `Denied` on `HTTPImpersonationDirect`. Only the first acknowledged
commit sets the child cookies. An exact retry returns the original metadata
without issuing more cookies. Stop never replaces the ordinary session.

Quorum and Revoke remain separate selections. A direct grant has zero
reviewers and active version 1. The pending Request, Approve and Deny HTTPS
features are not compatible with this explicit policy.

Select `StoreConfiguration.Impersonation` on the native password-plus-TOTP
graph. Provide an explicit impersonation policy, a dedicated child lookup key
and a retained envelope key. The existing deployment authorizer must allow
the selected impersonation actions for the exact actor, target and requested
application permissions. Run the existing Reference migration Plan and Apply
before enabling traffic; the selected profile installs the native
`identity_impersonation` history.

For an explicit multi-reviewer policy, use `impersonation.NewPolicyWithQuorum`
and select `Impersonation.Denial` as well. Reference installs v10–v11 of the
same history; schedule a maintenance window if the impersonation tables are
populated. With two reviewers, the first decision leaves the grant pending
at version 2, the second approves it at version 3, and the keyed Start expects
version 3. Quorum inspection, if enabled, returns safe metadata for both
decisions. The original one-approval profile keeps its wire contracts.

Use `FeatureSet.Impersonation()` to prepare and execute a request, then
prepare and execute approval with a different authenticated administrator.
Retain the prepared command binding so the original administrator can
reconcile ambiguous request and approval outcomes. The native
`ValidateUse` method verifies exact approved application permissions without
authenticating an ordinary session.

For keyed Go callers, set `Impersonation.Typed` with the retained
`KeyedRequest`, `KeyedApproval`, or `KeyedStart` custody you need. This does
not mount or advertise any HTTP route. If the corresponding HTTP selection
already supplies custody, leave that field unset in `Typed` to share the
same native owner. Reference rejects two custody selections for one operation.

After Plan, Apply and readiness, call `RequestGrant` with the original
ordinary administrator authentication and an idempotency key. Use the
returned grant ID and version with a different administrator's `ApproveQuorum`.
Retain command bindings for `RecoverRequestGrant` and `RecoverApproveQuorum`:
they return the original result even after later decisions. `CurrentQuorum`
instead returns the latest authorized version and safe decisions. Enable the
native Denial profile for this read with approval-based grants.

Use `Start` for an approved grant or `StartWithoutApproval` for the explicit
direct profile. Only the first acknowledged Start can reveal the child
credential and synchronizer. Use them with `PrepareStop` and `ExecuteStop`
to stop the child without issuing a replacement ordinary session.

For full private history, explicitly supply `Typed.PrivateAuthorization`.
It must allow the named `deny-result-private`, `revoke-result-private`,
`start-result-private` or `stop-result-private` action under
`identity.impersonation`, separately from ordinary operation authority.
`ExecuteDeny`, `ExecuteRevoke` and `ExecuteTypedStop` can return a committed
receipt with a disclosure error and no private result. Inspect that receipt
and recover using its original binding rather than issuing another command.
`RecoverStart` supplies historical metadata, never new credentials. None of
these results are added to the HTTP response schemas.

To list grants from Go, enable `Impersonation.Inventory` with a separate
cursor key and an audit budget within the native operation deadline. Use the
fixed or configurable Denial profile, or explicit direct activation. The
current ordinary password/TOTP administrator must be allowed
`identity.impersonation.list` on `identity.impersonation.inventory:grants`
in the authenticated tenant. Obtain the service with `FeatureSet.Impersonation`
and call `ListGrants` with the ordinary credential and a limit of 1–100. For each continuation,
pass the cursor unchanged with the same administrator, tenant and page size.
The audit store must acknowledge access and current authority must still
allow it before a page is returned. The result omits credentials, reasons and
proof; a derived session's listed lifecycle status does not authorize use.

Set `Impersonation.Inventory.Search` to enable exact `ActorID` or `TargetID`
filters (one at a time). Reuse the same filter when continuing. Reference's
atomic Plan/Apply installs the search indexes using a separate offline history;
use it only on a fresh database or with traffic stopped. For a live populated
database, the standalone PostgreSQL adapter has a distinct concurrent migration
history. Do not interchange those histories after installing either one.

To expose Start and Stop, also select `HTTPImpersonation` with exact trusted
origins and independent, retained keyed-Start envelope keys. Start requires
the original ordinary cookie and CSRF proof, the approved grant and version,
and an `Idempotency-Key`. Select `HTTPRate` and reuse the configured shared
administrative quota. If no earlier administrative selection supplies it, set
`HTTPImpersonation.AdminNamespace`, `AdminKey`, and `Denied`; the callback must
durably audit rejected admission. Leave those fields unset when another
selected administrative route owns the same quota. Every authorized Start
attempt, including a metadata-only retry, charges the original actor's shared
budget before retained command lookup. Known audited exhaustion returns `429`
with a bounded `Retry-After`, no command correlation and no cookies.
Only the first committed Start issues the child
credentials; exact retries return metadata. Stop requires the child cookie
and its own synchronizer and clears only the child cookies. Direct Go
request and approval do not add HTTP routes; leaving HTTP unselected adds
no routes or OpenAPI operations.

Set `Impersonation.Denial` to add native pending-grant denial. Apply the
forward migration plan before accepting traffic. An independent current
administrator can call `PrepareDenial` and `Execute`; the exact original
binding supports metadata-only `Recover`.

To expose only `POST /v1/impersonation/deny`, also select
`HTTPImpersonationDenial` and supply its trusted origins. When Start/Stop are
selected, omit Deny's origins so all three share the same ingress policy.
Deny requires the ordinary cookie and synchronizer and accepts `grantID`,
`expectedVersion: 1`, and a private `reason`. It rejects `Idempotency-Key`
and never sets a cookie. A second decision conflicts with the committed
terminal grant. Configure `HTTPRate` and reuse any selected administrative
quota; for Deny alone supply its admin namespace, key, and durable denial
auditor.

Set `HTTPImpersonationQuorum` to opt into
`GET /v1/impersonation/quorum?grantID=<canonical-grant-id>`. It requires
the complete native `Impersonation.Denial` history, `HTTPRate`, the original
ordinary password/TOTP cookie, and exact current grant-read permission.
No CSRF proof or idempotency key is required. This read does not select
Deny, Start, or Stop.

Leave the quorum quota fields unset when Deny or another selected
administrative transport supplies the shared owner. With no existing
owner, configure the quorum admin namespace, key and durable denial
auditor. Success returns only approval count, safe approver metadata and
grant status without issuing credentials or changing grant state.

Set `HTTPImpersonationRevocation` to opt into
`POST /v1/impersonation/revoke`. Configure `HTTPRate` and the shared
administrative quota. For revocation alone, supply its trusted origins and,
if no shared quota exists, the admin namespace, key and durable denial auditor.
When Start/Stop or Deny already supplies origins, omit revoke's origin list.
Use the original password/TOTP cookie and `X-CSRF-Token` with the exact
grant ID, expected version, and private reason. Omit `Idempotency-Key`.
A committed response returns only the command ID and revoked grant metadata;
the child is immediately denied by authoritative use checks, and ordinary
sessions are unchanged. Direct Go callers can use `PrepareRevoke`, `Execute`,
and `Recover` with the original binding.

Set `HTTPImpersonationRequest` to opt into keyed
`POST /v1/impersonation/request` without selecting Start, Stop, or any other
impersonation route. Configure the shared admin quota and mapped HTTPS
origins if not already selected, and give `KeyedRequest` a stable
configuration ID and retained binding-encryption keys. The request selects
the target, scope, reason, duration in seconds, and exactly the configured
approval count under the original administrator's cookie and CSRF proof.
An exact `Idempotency-Key` retry returns the original pending receipt without
issuing any credential. Retain old custody keys while their mappings are
recoverable; a key-only retry does not cross policy revisions.

Set `HTTPImpersonationApproval` to opt into
`POST /v1/impersonation/approve` independently of Request and Start. Supply
separate approval binding custody keys and reuse the shared administrative
quota and mapped HTTPS origins where selected. A distinct reviewer submits
their own ordinary session and CSRF proof, one `Idempotency-Key`, the grant
ID, expected version and private reason. The exact retry returns the
original decision without starting impersonation or issuing credentials.

## Managed SCIM User deactivation

Select `HTTPManagedSCIMUsersPatch` and apply its migration plan, which includes
the existing Organization directory membership history. Use an issued managed
bearer and the current strong `If-Match` to PATCH `active` to `false`. The
User remains readable as inactive. The same transaction withdraws only the
connection's current membership source. The last directory source may remove
directory-owned access; global identity status and unrelated grants remain
unchanged. A retry of a committed request returns its original response.

## Managed conditional SCIM Group DELETE

Set `HTTPManagedSCIMGroupsDelete` to opt into
`DELETE /scim/v2/Groups/{resource_id}` with one issued managed bearer and the
original strong `If-Match`. Send no body. `Idempotency-Key` is optional; it
aliases the same native canonical request and may not retarget it. The first
committed deletion and an admitted replay both return an empty `204`. Member
Users, nested Groups and organization memberships are not removed. Co-selected
Group/User routes share the owner and quota; Group routes must also agree on
the member ceiling. No other route or new SQL is introduced; the migration
plan selects the existing shared canonical-request alias history when needed.

## Managed conditional SCIM Group PATCH

Set `HTTPManagedSCIMGroupsPatch` to select only
`PATCH /scim/v2/Groups/{resource_id}`. Use the issued managed bearer, the
original strong `If-Match`, and canonical `application/scim+json` PatchOp. The
native owner validates ordered operations and current authority, applies
typed in-scope members, and retains the original committed result for
equivalent retries. A changed request with a stale version does not write.
The native and quota settings must remain zero when a co-selected User or
Group route owns them. Co-selected Group routes share the exact member ceiling.
No other operation or migration is enabled.

## Managed conditional SCIM Group replacement

Set `HTTPManagedSCIMGroupsReplace` to select only
`PUT /scim/v2/Groups/{resource_id}`. When another Group or User route already
owns the native connection and protocol quota, leave `Native`, `RateNamespace`
and `RateKey` zero. All selected Group operations share the explicit member
ceiling. The route is tenant HTTPS and issued-bearer only; it needs no new
migration beyond the managed SCIM connection and Group store history.

Send the original strong `If-Match` and the full Group as
`application/scim+json`, without `Idempotency-Key`. A success returns the
committed Group with its ETag and Location. An equivalent retry with the
original precondition can return that original result after current admission,
without another write. Omitted writable values follow native replacement
semantics; referenced resources must resolve with the supplied type within the
connection. Other methods and routes remain independently selected.

## Google One Tap redirect-button sign-in

Use the same native One Tap and session baseline as popup, but set
`OneTapConfiguration.Redirect = true`, set `Start.Issuance.CallbackURL` to
the configured origin plus `/v1/oauth/onetap-callback`, and leave
`Start.Issuance.Cookie` zero. Register that exact endpoint with Google. The
selected native issuer uses a separate host-only, HttpOnly, Secure cookie
with `SameSite=None` and the callback path. Enable either HTTP route
explicitly with `HTTPOneTap`; the popup profile is not a fallback.

Start takes the original signed device cookie and one `Idempotency-Key`.
Use its committed projection to render the Google redirect button; pass
`state` as the button state rather than an authentication token. The Google
form POST uses the path cookie, `state`, signed `credential` and the matching
`g_csrf_token` cookie/value. Sender origin and the ambient Lax device cookie
are not callback authority. A fresh commit signs in the existing linked
account and returns the ordinary session and synchronizer cookies. Use the
existing session read and strict logout routes. No UI or live Google setup is
provided by Reference.

## Google One Tap popup sign-in

Set `StoreConfiguration.OneTap` on the PostgreSQL password/session baseline.
Provide `OneTapConfiguration.Start` with a Google callback-mode provider, the
original pre-auth cookie and trusted origin, a separate native OAuth schema,
and the native capability, coordinator and sealed-grant settings. The
Reference graph supplies its PostgreSQL session repository, authoritative clock,
counted risk and capability preparation owners. Set `Completion` with the
retained flow keys and the same native session issuer and CSRF key as the
existing reader and logout. Keep the configured provider alive through server
shutdown. It is borrowed, not closed by Reference.

Apply the selected migration plan with `identity/oauth/postgres` alongside the
existing identity, session, MFA, capability, risk, audit and outbox owners;
then initialize and check Reference readiness. These forward histories retain
the existing account and session issuers' data. Do not drop the migrations to
disable the routes.

With `HTTPOneTap.EnableStart` and `EnableCallback`, the server exposes
`POST /v1/oauth/onetap-start` and `POST /v1/oauth/onetap-callback`. Use the
configured HTTPS origin and signed browser device. Start takes one popup
experience and a caller idempotency key; use an unchanged request for an
uncertain Start, never for a different callback credential. The callback
requires the original flow cookie and Google's separate double-submit
`g_csrf_token`. It signs in an existing linked account with known-empty MFA
authority. Fresh success sets the ordinary session cookie and a separate
synchronizer cookie; no bearer is returned in JSON or redelivered on replay.
When using the selected cookie session routes, send that synchronizer value as
`X-CSRF-Token` on `POST /v1/session/signout`. Co-selected providers using a
shared logout route must agree on the synchronizer cookie's attributes.

Both HTTP operations are opt-in. This profile does not provide a UI, redirect
mode, signup or account linking. See [the HTTP module](../http/oauth/README.md)
for the wire contract and [the native module](../oauth/postgres/README.md) for
credential custody and tokenless unknown-outcome recovery.

## Standalone public provider discovery

`StoreConfiguration.ProviderDiscovery` explicitly selects public
`GET /v1/oauth/provider-list` on the existing PostgreSQL `DurableAdmission` and
`HTTPRate` base. This standalone feature needs no password, OTP, delivery,
session or social-signin graph; mixed authentication selections are rejected.
Supply `ProviderDiscoveryConfiguration.Catalog` with the actual selected
built-in provider owners and a stable 32-byte cursor key. Composition constructs
the real immutable `providers.NewCatalog` snapshot without protocol IO; callers
retain their provider lifetimes and clear source key bytes after construction.

Set a dedicated `RateNamespace`, positive `EmergencyMaximumKeys`, bounded
`Degraded` recorder and explicit `MaximumDuration` from 1ms through 30s.
`Authorize` must be the same comparable service handle as
`ReferenceConfig.Policies.Authorize`; it binds the sealed graph and is never
called to authorize an anonymous catalog read. The complete server policy set
and tenant resolver remain required deployment configuration, but the public
route does not invoke them or reinterpret public hosts as tenants.

Use the normal `ComposeStores`, `ComposeProviders`, zero-delivery
`ComposeWorkers`, `ComposeFeatures` and `NewServer` sequence. Apply the existing
selected identity, risk and `rate-limit/postgres` migration plan, then call
`FeatureSet.Initialize`. No provider-discovery schema or authentication
migration is added. Configure an exact HTTPS `PublicHosts` binding in the
server's network policy. Other operations retain their tenant-only guard.
Omitting `ProviderDiscovery` advertises and serves no provider-list operation.

To translate selected discovery errors, set
`ReferenceConfig.ProviderDiscoveryLocalization` to an
`oauthhttp.ProviderListLocalizationConfig` with a default locale and the four
default messages documented by `http/oauth`. This option requires standalone
provider discovery. It uses bounded `Accept-Language`, never cookies or
sessions, and returns the actual rendered locale as `Content-Language` without
changing the machine error, status, or retry hint. Nil keeps the original
machine-only response. `NewServer` freezes the configured catalogs.

Call `/v1/oauth/provider-list?limit=1` without Authorization, session, Origin,
CSRF token or Idempotency-Key. The required canonical limit is 1..100; an
optional nonempty cursor continues the same snapshot and limit:

```json
{"page":[{"id":"github","displayName":"GitHub","supportedModes":["authorization_code"]}],"nextCursor":"opaque-continuation"}
```

The last page omits `nextCursor`; an empty catalog returns `{"page":[]}`.
Only configured safe IDs, labels and actual modes are returned, never client
IDs, secrets, endpoints, scopes or raw profiles. Responses are bounded and
no-store, with no cookie issuance, redirects, implicit HEAD/OPTIONS or CORS.
The existing PostgreSQL safe-rate owner supplies anonymous IP admission and
its bounded emergency policy; only known rate denial emits `Retry-After`.
`StoreSet.Close` cancels and drains public catalog calls and closes its owned
limiter without closing the borrowed PostgreSQL pool or provider owners.

`TestReferencePostgresProviderDiscoveryHTTPS` in
[provider_discovery_integration_test.go](provider_discovery_integration_test.go)
exercises this public composition through a real local TLS listener and the
owned PostgreSQL rate backend. This discovery profile does not complete social
signin, reference-wide qualification or application deployment.

## Managed SCIM connection creation

`StoreConfiguration.HTTPManagedSCIMCreate` independently enables
`POST /v1/scim/connection-create`. Supply the native provisioning field policy,
an existing service principal in the configured graph, authorization at the
selected revision, and stable dedicated credential and cursor keys. Reference
uses the graph's primary session, organization, PostgreSQL and envelope owners.
Install the selected managed `scim/postgres` and atomic `rate-limit/postgres`
histories with the existing migration plan and apply workflow before serving.

If organization HTTP already has an administrative limiter, leave `AdminRate`
nil to reuse it. Otherwise supply its deployment namespace, key and required
denial auditor. Create alone does not select Get/List, SCIM Bulk, provisioning
HTTP, or connection deletion.

Present a current verified administrator's bearer session and an
`Idempotency-Key`, with the organization, provider and native core User
mappings in the JSON body. Ambient session cookies do not authorize this
call. Save the returned provisioning bearer from the first confirmed Create;
the same authenticated request with the same key returns only its original
connection metadata, and a different request using that key conflicts.

Set `HTTPManagedSCIMCreate.EnableTokenRevoke` to additionally select
`POST /v1/scim/connection-token-revoke`. Save the issuance-only `tokenID` and
connection version with the original bearer. Send those identifiers and the
connection ID in the JSON body as `tokenID`, `expectedVersion` and
`connectionID`. Use a fresh verified administrator session bearer with native
`org:scim-credentials` authority; send no `Idempotency-Key` or query fields.
The same native owner withdraws that exact credential and returns only
`{"propagation":"revoked"}` for confirmed success or an exact committed retry.
No replacement credential is issued. Existing directory records and sibling
credentials remain in place. Without the opt-in, Create returns its previous
wire shape and the revocation route is absent.

To select `POST /v1/scim/connection-update`, also configure
`HTTPManagedSCIMCreate.MappingUpdate` with the trusted HTTPS Origins. This
route uses the graph's ordinary session cookie, the original `X-CSRF-Token`,
fresh native `org:scim-write`, the shared administrative quota, and the
original `Idempotency-Key`. Send the exact organization, provider, connection,
expected version, complete mappings and `remove-membership` disposition.
The native transaction changes only that mapping profile and returns the
redacted successor. It does not rotate the bearer or rewrite existing
directory records. Omit `MappingUpdate` to expose no route or OpenAPI entry.

Set `HTTPManagedSCIMCreate.Rotation` with trusted HTTPS Origins to select
`POST /v1/scim/connection-rotate`. Send the original administrator session
cookie, matching Origin, `X-CSRF-Token` and only `connectionID` plus
`expectedVersion` in JSON. The path uses the graph's existing native
connection owner and shared secret quota, not the administrative quota.
No Authorization header or client idempotency key is accepted. The confirmed
original response alone returns the replacement bearer and its nonsecret
`tokenID`, alongside the redacted successor and the old bearer's revoked
disposition. An exact retry does not reveal the replacement again.

Set `HTTPManagedSCIMCreate.Deletion` with trusted HTTPS Origins to select
`POST /v1/scim/connection-delete`. Before serving that profile, plan, apply
and check the selected SCIM PostgreSQL history using the normal migration
workflow. Its independent deletion history installs admission storage,
expands and validates the connection state, then permits an unassessed legal
hold. Disabling the option removes the route and its OpenAPI entry; retain
applied migrations and original pending records on rollback.

Call with the ordinary administrator session cookie, matching Origin and its
stored `X-CSRF-Token`. The body contains only `connectionID` and `expectedVersion`;
do not send `Authorization` or `Idempotency-Key`. Confirmed admission denies
the selected provisioning bearer and returns the original pending cascade.
Retry the exact selector in the same session after an uncertain response.
Existing users, memberships, mappings and other connections remain unchanged;
the pending response does not establish completed cleanup.

### Finalize a pending managed SCIM connection deletion in Go

Set `StoreConfiguration.SCIMDeletionHistory` to
`SCIMDeletionHistoryPrepare` to prepare an existing primary. Apply the normal
Reference migration plan, then use `StoreSet.SCIMDeletionMigrations` in the
order returned. Pass each source and its exact namespace to the existing
PostgreSQL migration runner. The native runner handles concurrent indexes;
do not apply them inside the Reference transaction.

Run all Reference instances serving standalone managed User PATCH on that
phase before applying `SCIMDeletionHistoryCutover` on the same primary.
Upgrade any external standalone PATCH writers to native preparation
provenance first as well. Loading a source does not prove that the fleet was
upgraded. Cutover supports retained password-change and signup input
disposition history. It preserves exact historical replay but rejects new
retained PATCH input without provenance. Bulk child PATCH is a separate writer.

After cutover, select `SCIMDeletionHistoryTerminal` and install the remaining
native sources. Configure `SCIMConnectionDeletionFinalization` only if a
trusted Go caller should finalize deletions. The finalizer consumes existing
SCIM, organization, SSO and audit checkpoints and independently retained
evidence keys; it does not run cleanup or other producers on the caller's
behalf. Do not reuse key material between producers. An authorized operator
can record the hold decision, observe material readiness, record the native
SCIM acknowledgement and settle the exact original cascade through
`FeatureSet.SCIMConnectionDeletionFinalization`. An observation is not an
authorization to settle. Use the original native idempotency key after an
uncertain commit; the terminal transaction rechecks the current hold and
custody. Omit the finalizer configuration to disable it while retaining the
terminal phase. No HTTP operation is added or enabled by the native history
or finalizer selection.

## Optional session cache

The independently selected [canonical family consumer](session_family_cache.md)
uses original retired-token authority and native durable confirmation around
the same cache. `HTTPSession.FamilyReplayRevocation` runs it on the existing
refresh route, so a replayed rotated-away cookie revokes its whole family.

The [independent-graph membership consumer](session_cache_membership.md)
demonstrates the original admission cutoff across separately composed graphs
after native membership removal and readmission.

Set `Session.Cache` to `SessionCacheConfiguration{Codec: ..., Valkey: ...}` to
select the standalone-TLS encrypted positive cache for `FeatureSet.Sessions().Get`
and the independently selected session GET route. Supply the same positive
deployment epoch to both configurations, sufficient payload bounds, a dedicated
Valkey namespace credential and a verified CA bundle. Leave `Valkey.LookupKeys`
empty: composition copies the native reader's complete lookup custody. Envelope
keys come from the existing borrowed `ReferenceDependencies.EnvelopeKeys`; the
native clock also remains borrowed. Keep the whole cache budget within the
session budget, reserving the primary read budget plus two cache timeouts for
read and best-effort fill.

Construction validates and freezes configuration without network IO. Explicit
`FeatureSet.Initialize` probes the real cache before readiness. Ordinary reads
may reuse only genuine primary evidence until its original exclusive deadline
(at most 20 seconds from authoritative reading), even after lost invalidation.
Copies, hits and fills never renew that deadline; expired evidence requires
primary admission, never stale fallback. Cache outages use bounded healthy
primary admission. Protected metadata, signout and domain mutations do not use
this read projection. `StoreSet.Close` cancels/joins graph work and closes only
its owned idle cache; it never closes the supplied pool or key provider. Nil
`Session.Cache` changes no behavior, route, migration or advertised capability.

## Optional OIDC account linking

For strict generic OAuth2 UserInfo rather than OIDC, use the
[generic OAuth2 walkthrough](OAUTH2.md). The same opt-in linking and signin
routes derive the exact configured generic provider facts; no named integration
driver or vendor token policy is selected.

`SocialOAuth` composes configured explicit-self linking with the real password,
session, capability, risk, audit and PostgreSQL owners. Select
`HTTPSocialOAuth.LinkStart` and `HTTPSocialOAuth.Callback` independently. This
profile links an external account to an existing verified password user; it
does not sign in, create another session, refresh provider tokens or unlink.
`SigninStart` requires the separately selected native signin profile below;
linking-only configurations continue to expose no signin route.

Start with the existing password-signup/signin, session and OTP configuration.
Supply one `oauth.NewOIDCProvider` with fixed HTTPS issuer/endpoints/client,
`response_mode=query`, S256, an explicit signing-algorithm/key-set policy and
redirect URL `<origin>/v1/oauth/callback`. `SocialOAuth` also requires a dedicated
RP schema, stable configuration/intent key, independently versioned state/PKCE/
envelope keys, exact success/error callback allowlists, bounded lifetimes and
the same coordinator policy/counter authority as the password graph. HTTP
selection requires the shared `HTTPRate`; no application domain store or
transaction implementation is needed. Apply the selected graph's migration
plan before startup, including its forward preparation-erasure, counter-alias
and RP/token-vault histories. Keep original provider/key versions available
until their in-flight custody has drained.

The provider may explicitly select `oauth.ClientSecretPost` when required by
its configured profile. Client credentials then remain in the HTTPS token form,
not a browser URL or Basic header. The complete PostgreSQL HTTP fixture includes
this linking/signin/session/logout profile alongside the public-client journey;
it is controlled-provider evidence, not Google or Apple live interoperability.

Consumer journey:

1. Register, receive verification, verify and sign in through the existing
   password routes. Retain the original session cookie and CSRF token.
2. Send `POST /v1/account/link-start` with that cookie, exact `Origin`,
   `X-CSRF-Token` and a stable `Idempotency-Key`. Its JSON body contains
   `provider`, allowlisted `callback` and `errorCallback`, the configured
   `scopes` array and `signupDisabled: true`.
3. Navigate the same browser to the returned `redirectURI`. The provider returns
   `GET /v1/oauth/callback` with its exact issuer, original state and either a
   code or provider error. Do not add an idempotency header to the callback.
4. A committed result redirects with 303 to the original allowlisted URL.
   Linking preserves the original session's remember-me policy and issues no
   cookie. Exact callback replay never exchanges the code again. The native
   credential-epoch change can invalidate the old session: use the existing
   password signin route for subsequent authenticated work, not social signin.

The executable public-API fixture is
`TestReferencePostgresConfiguredOIDCLink` in
[social_oidc_integration_test.go](social_oidc_integration_test.go). It bootstraps
real PostgreSQL owners and captures verification delivery; only the external
TLS OIDC provider is controlled. Its companion cases exercise persistent
sessions, collisions, concurrent callbacks, original-key rotation, refusal,
rollback and expired-proof recovery. See the
[native service contract](../oauth/postgres/README.md) and
[HTTP contract](../http/oauth/README.md) for trusted maintenance and failure
semantics. Full social OAuth and platform qualification remain unfinished.

## Optional existing-account OIDC signin

For explicit generic OIDC first-account creation instead of existing-account
signin, use the [first-account profile](SOCIAL_SIGNUP.md). The selection does
not fall back between modes; nil keeps the existing-account-only default.

Add `SocialOAuth.Signin` to the configured linking graph to select the native
existing-account signin owners. Supply the fixed service actor, allowlisted
callback, original flow-key index/TTL/token size/cookie, authentication-risk
configuration ID and native `SigninCompletionConfig`. Completion must match
the common session repository, namespace, audience, issuer and CSRF custody.
The graph reuses its counted/audited risk evaluator and retained flow keys;
consumers do not supply another store, transaction or authentication engine.
Apply the graph's selected forward migrations, including OAuth session-purpose
expansion and validation, before startup. Readiness requires the final selected
constraint without changing historical migration collision guards.

HTTP remains independently opt-in: select `HTTPSocialOAuth.SigninStart` and
`Callback`, plus the existing `HTTPPreAuth` device-cookie issuance and `HTTPRate`.
The HTTP social origin must equal the shared preauth origin; composition rejects
a mismatch instead of advertising an unusable preauth method. Native-only
selection does not impose this transport relationship.
Use Lax flow/device cookies for top-level provider GET navigation and matching
Lax authentication-cookie policy when sharing the callback with linking.
Supply a distinct secure host-only `session.CSRFCookiePolicy` for same-origin
application callbacks. The authentication cookie remains HttpOnly; only its
separate synchronizer cookie is browser-readable.

1. Send `POST /v1/session/preauth-issue` with `{"method":"oauth","remember":false}`
   and exact `Origin`. Retain the returned flow ID and browser cookies.
2. Send `POST /v1/oauth/signin-start` with exact `Origin`, a stable
   `Idempotency-Key`, and `flowID`, `provider`, allowlisted `callback` and
   `errorCallback`, configured `scopes`, `signupDisabled: true` and the same
   resolved `remember` choice. Retry this original flow/key rather than issuing
   another preauth flow.
3. Navigate the same browser to `redirectURI`. A new committed callback returns
   303 to the original application URL and sets the authentication and CSRF
   cookies. Provider denial redirects to the original error URL without either
   credential. Callback replay neither exchanges again nor reveals credentials.
4. Use `GET /v1/session/get` through the existing common session owner. For
   `POST /v1/session/signout`, send exact `Origin` and copy the synchronizer
   cookie into `X-CSRF-Token`. Confirmed logout revokes the session and deletes
   both cookies; wrong CSRF deletes neither and does not revoke the session.

`TestReferencePostgresConfiguredOIDCSigninHTTP` in
[social_signin_http_integration_test.go](social_signin_http_integration_test.go)
executes this complete configured HTTP journey against real PostgreSQL, for
browser/persistent sessions and provider denial. Only the external TLS provider
is controlled. This selected profile does not enable signup, MFA fallback,
refresh, unlinking or other OAuth variants. It is not full M17/M18 qualification.

## Optional enterprise OIDC sign-in

Select `EnterpriseOIDC` on the PostgreSQL organization and common session graph.
Configure one already-installed static provider by its exact organization ID,
provider ID, enabled version, credential generation and mapping version. The
provider, verified domain and existing member link remain native authorities.
Linked-member sign-in is the default. Apply the selected Reference migration
plan before initialization.

The [enterprise SSO discovery profile](SSO_DISCOVERY.md) separately opts the
selected provider into native and HTTPS discovery using its current verified
domain, existing browser-device policy and shared abuse controls.

Select `SSOProviderRegisterOIDC` with the native registration authorization
owner for one configured tenant and organization. Apply the Reference
migration plan, then select `HTTPSSOProviderRegisterOIDC` separately to expose
`POST /v1/sso/provider/register-oidc` with trusted HTTPS origins and the shared
administrative quota. The original password-session cookie, CSRF synchronizer,
and one `Idempotency-Key` are required. Registration stores explicitly supplied
static metadata and mappings as a disabled initial version; domains remain
pending. It does not install credentials, verify domains, or enable sign-in.
Under current authorization an exact retry returns the original result without
creating another provider.

To also accept discovery registration on that route, set `Discovery` with
the exact approved issuer and discovery URL. The discovery request includes
`"mode":"discovery"`, `domains`, and `mapping` only. By default Golib resolves
the configured HTTPS source directly over public addresses without redirects
or credentials. Native registration keeps the approved metadata from the
original keyed request and does not resolve it again on exact retries. Without
`Discovery`, the route and OpenAPI remain static-only.

Select `SSOProviderRegisterOAuth` for the separate static enterprise OAuth2
registration profile, then opt into `HTTPSSOProviderRegisterOAuth` to expose
`POST /v1/sso/provider/register-oauth`. Apply the Reference migration plan
including the OAuth2 provider protocol prefix. The route requires the current
original password-session cookie, same-origin CSRF synchronizer, keyed retry
and administrative budget. The browser sends the configured HTTPS endpoints,
identity-proof policy, domains and attribute mapping. The native owner returns
the original disabled provider and pending domain requirements on exact retry.
The route does not fetch endpoints, install credentials, verify domains or
select OAuth2 sign-in. OIDC registration stays independently configured.

Select `SSOProviderRegisterSAML` with a fixed HTTPS `TrustedOrigin` for
the deployed service provider. Opt into `HTTPSSOProviderRegisterSAML` to
expose `POST /v1/sso/provider/register-saml` and configure the admin
browser origins separately. Apply the Reference migration plan for
`organization/postgres` and `sso/postgres` before serving the route.
An authorized caller supplies explicit IdP settings with base64 DER
certificates, pending domains and an attribute mapping. The disabled
provider result returns stable SP entity and ACS identifiers for setup;
it does not serve signed metadata, install credentials, verify domains
or enable SAML sign-in. Retrying the same key and configuration returns
the same registration while the original browser still has authority.

Select `SSOProviderEnable` for one configured tenant and organization to
enable a disabled provider. The default profile is static OIDC. To select
static OAuth2 or SAML instead, set `Protocol` to `oauth2` or `saml` and supply
the dedicated native `DisableAuthorization` owner. SAML also requires the
deployment's fixed HTTPS `TrustedOrigin`, an installed SP signing credential
and a verified domain. Every profile requires current native `org:sso-write`
enable authority. Apply the selected Reference migration plan before
initialization; the OAuth2 and SAML prefixes do not select login. Select
`HTTPSSOProviderEnable` separately to expose
`POST /v1/sso/provider/enable` with trusted HTTPS origins and the shared
administrative quota.

The browser sends the original cookie, CSRF synchronizer, one
`Idempotency-Key`, and the exact `providerID`, `expectedVersion` and
`domain`. The chosen provider must already have an installed credential
and an authoritative verified domain. Native preparation retains the first
readiness observations; retry with the same body and key without supplying
freshness data. Success exposes only the original committed provider ID,
version, enabled flag and completion. Authorization withdrawal hides the
outcome until a currently authorized retry.

Select `SSOProviderCredentials` with the tenant, organization, credential
ingress key and lifetime bound, and the fresh `org:sso-credentials` authorization
owner. Apply the Reference migration plan before initialization. Select
`HTTPSSOProviderCredentials` separately to expose
`POST /v1/sso/provider/credentials-rotate` for disabled static OIDC providers,
with trusted HTTPS origins and the shared administrative quota.

Send the original cookie, CSRF synchronizer and `Idempotency-Key`. The body
identifies the provider and expected version, carries its authenticated
encrypted reference, and selects no overlap. The Reference server does not
accept plaintext or enable the provider. A currently authorized retry with
the exact same key and body can recover the original committed successor
after the reference expires; a new rotation still requires fresh ingress.

For SP signing credential rotation on a disabled static SAML provider, select
both `SSOProviderCredentials` and `HTTPSSOProviderCredentials`, then call
`ComposeStoresWithSAMLSSOProviderCredentials(c, deps, spOrigin)`. Supply the
deployment-owned fixed HTTPS SP origin used by native registration, not a
browser field or the IdP origin. Apply this graph's Reference migration plan
before initialization; it adds the existing provider protocol histories,
without selecting SAML login or replay storage.

This selection uses native local registration and SP signing credential
validators, retains current cookie/CSRF custody and fresh native authorization
on every exact keyed retry, and changes no IdP pins or provider enablement.
It performs no provider network I/O; ordinary OIDC and explicit OAuth2
credential rotation remain unchanged.

Select `SSOProviderDisable` with `Protocol: "saml"` and the dedicated native
disable authorization owner. Apply the selected Reference migration plan and
opt into `HTTPSSOProviderDisable` for `POST /v1/sso/provider/disable`. The
same browser cookie and CSRF synchronizer are required, and no caller
idempotency key is accepted. Send the exact provider ID, predecessor version,
reason and drain or revoke disposition. The native owner refuses new sign-ins
without checking for a usable signer. An exact authorized retry returns its
original disposition count without issuing credentials. OIDC and OAuth2
remain independently selectable. This selection does not enable SAML sign-in.

For a Reference graph using native required SSO, select
`ssopg.EnforcementSigninPolicy{}` (`github.com/faustbrian/go-sso/postgres`) in
`PasswordSignin.Native.SigninPolicy`. Keep the common session and OTP sending
owners and select cookie-based email/password sign-in with a TOTP completion
owner. The native default method is TOTP. Do not select email or phone OTP
sign-in, magic-link consumption, registration that signs the user in after
verification, social sign-in, One Tap, OAuth proxy, passkeys, anonymous access,
or username or phone password sign-in in this graph. Reference rejects these
combinations even when their HTTP routes are disabled. Verification-only
registration remains available.

Use the same PostgreSQL session schema for the password and common session
owners. Before serving this profile or activating required mode, use the
configured graph's `ReferenceMigrationCheck`, `ReferenceMigrationPlan`, and
`ReferenceMigrationApply`. Select the normal graph owners, including
`organization/postgres`, `sso/postgres`, and `identity/session/postgres`.
The plan reuses the existing organization, domain and provider histories and
adds the enforcement and restricted recovery histories. Do not hand-install
their SQL into a database managed by Reference.

Selection neither changes policy nor mounts administration routes. Do not run
a second sign-in graph that omits the selected policy. Application-defined
password policy callbacks do not select this Reference restriction or its
migrations.

To opt into browser enforcement updates for one trusted tenant and organization,
select `SSOEnforcementUpdate` alongside the required-SSO sign-in profile.
Configure current organization enforcement authority, the separate readiness
authority and issuer for break-glass recovery, and a bounded TOTP age. Select
`HTTPSSOEnforcementUpdate` separately with trusted HTTPS origins and the shared
administrative quota. Apply the migration plan before enabling the route.

`POST /v1/sso/enforcement/update` takes the original cookie, CSRF synchronizer,
and an `Idempotency-Key`. A disabled policy can become required for one enabled
OIDC provider and verified domain; a required policy can return to disabled.
Send the exact current revision. On retry, keep the same key and payload:
success returns that command's original successor, not the current policy.
The route never issues a recovery grant or accepts caller-selected exclusions.

To opt into browser break-glass recovery, select `SSOBreakGlassConsume`,
`HTTPSSOBreakGlassConsume`, and the ordinary `HTTPPreAuth` on the same
trusted HTTPS origin. Give the HTTP selection a distinct retained request-key
namespace for original command correlation. Reuse an existing administrator
limiter or configure its shared rate policy. Apply the selected Reference
migration plan before serving.

With an original unused grant, call `POST /v1/session/preauth-issue` with
`method: "sso-recovery"`, the organization ID, policy version, and `proof`.
Send the resulting isolated flow cookie, `preAuthID`, matching organization ID
and policy version, and original `capability` to
`POST /v1/sso/break-glass/consume` at that same origin. Do not send a
caller-generated command ID or idempotency key. A fresh redemption returns
only bounded recovery credentials; retries do not return them again. This
does not create an ordinary session or change the enforcement policy.

Set `EnterpriseOIDC.StandaloneStart` to render the committed authorization
redirect with the standalone OIDC adapter. The browser flow and native callback,
session, linking, JIT, and role policies do not change. Leave it unset for the
previous renderer.

Set `EnterpriseOIDC.StandaloneCallback` independently to complete the admitted,
already parsed callback with the standalone OIDC adapter. PostgreSQL still owns
the original reservation, encrypted token custody, session issuance, explicit
linking, first-login provisioning, and role synchronization. Adapter errors do
not retry native completion. Leave it unset for the existing native callback.

Select `HTTPEnterpriseOIDC` separately to expose the browser routes. Provide
the original-flow key index, the allowlisted application `SuccessCallback`,
and the secure CSRF cookie policy, and select
HTTP rate admission, the browser device and flow owners, and the common cookie
session routes. Use the same trusted HTTPS origin and the fixed provider return
URI `<origin>/sso/oidc/callback`. When also selecting social OIDC browser sign-in,
configure both to use the same CSRF cookie policy. Enterprise migrations retain
the shared OAuth session schema prefix so later social opt-in preserves existing
history; installing that prefix does not enable social admission or routes.

1. Obtain the flow ID and browser cookies with `POST /v1/session/preauth-issue`
   and `{"method":"sso-oidc"}`. Start with `POST /v1/sso/signin-start`, the exact
   provider, flow, command, `SuccessCallback`, and an allowlisted error URL. Retain the body and
   `Idempotency-Key` across retries.
2. Follow the authorization URL and return to `GET /sso/oidc/callback` with the
   original cookies. Only a fresh acknowledged callback sends the session and
   CSRF cookies. Replay does not exchange the code again or return credentials.
3. Use `GET /v1/session/get`. For `POST /v1/session/signout`, send the exact
   `Origin` and copy the CSRF cookie into `X-CSRF-Token`; a successful signout
   revokes the session and removes both cookies.

For explicit linking, set `HTTPEnterpriseOIDC.ExplicitLink` and apply the
selected migration plan. This profile requires the native password-session
owner and a host-only SameSite=Lax session cookie. A current member with a
fresh password session and no enrolled factors sends `POST /v1/sso/signin-start`
with `"link":true`, the exact origin, session-bound `X-CSRF-Token`, and a
retained `Idempotency-Key`. Omit the anonymous flow ID and do not request a
persistent session. The same provider return URL links the previously unseen
subject to the member without issuing session or CSRF credentials. The
member can then use ordinary enterprise sign-in; the link is never inferred
from the provider's email claim. If the selected plan adds the retired-subject
index, stop writes during that migration. Reference builds the index
transactionally and must not share its migration history with the standalone
concurrent build on the same primary.

To synchronize provider-owned custom roles on repeat sign-in, also select
`EnterpriseOIDC.RoleSync` and configure organization dynamic roles. Supply a
`StaticOIDCRoleMapping` for the exact pinned organization, provider, and mapping
version. Add each mapped claim to `ClaimNames` in the provider's
`Completion.Profiles` entry. A verified boolean `true` grants the mapped role
and `false` withdraws that provider's grant; missing or malformed claims deny
sign-in.
Organization permission checks combine provider roles with independent direct
and team grants. Role changes deny older organization-bound sessions; the new
cookie binds the current organization policy revision.

Apply the role-sync migration plan before enabling the selected provider. An
existing provider is not automatically projected by installing the migrations;
the native provider lifecycle must establish its current eligible generation
before role sync can issue a session. Keep the selected permission reader in
place while any managed grants are active. Leaving `RoleSync` unset on an
ordinary enterprise installation does not require these migrations.

For eligible first logins, explicitly set `EnterpriseOIDC.JIT` to an
`EnterpriseOIDCJITConfiguration` with a positive `PolicyVersion`, the tenant's
existing mailbox `Address` parser and identifier-retirement `Directory`
settings. Project the installed mailbox and verification claims in the
provider's `ClaimNames`. Only a never-linked subject with a signed boolean
verification of a mailbox at the exact routed domain can create a new user.
The organization graph supplies its existing membership policy and limits;
the new account is an ordinary member. Existing users are never linked by
email. Apply the upgraded plan before enabling this selection. Its additive
histories preserve existing users, memberships and factor generations. Run it
in a maintenance window with writes stopped: the Reference operator uses
transactional index builds so the new indexes and migration receipts commit
together. Do not mix this Reference history with the standalone concurrent
index history on the same primary. HTTP uses the same routes and cookies. No
extra public capability is advertised.

## Optional enterprise OAuth2 sign-in

The [generic client-secret Basic profile](enterprise_oauth2_basic.md) selects the
installed provider's exact authentication method without a Post fallback.

Select `EnterpriseOAuth2` for an existing linked member of one installed
static provider. Pin the verified domain, organization, provider version,
credential generation, mapping, client, scopes, and separate authenticated
identity endpoint in its native configuration. Leave `Exchange.Profile.ID`
unset so Reference derives it from that installed provider. This profile
does not use ID tokens, match users by email, or enable provisioning, member
linking, role sync, or provider-token export. Install and activate the provider
through the native SSO management owners, with disable authority configured.

Select `HTTPEnterpriseOAuth2` separately. Use the common cookie session routes,
original flow and browser-device policies, strong rate admission, and the
exact trusted HTTPS origin. Register `<origin>/sso/oauth2/callback` at the
provider. Set `SuccessCallback` to the distinct, allowlisted landing URL.
When sharing the start route with OIDC, use distinct installed provider IDs
and a common tenant, origin and CSRF cookie policy. A selected social callback
must also share that CSRF policy.

1. Obtain the original flow with `POST /v1/session/preauth-issue` and
   `{"method":"sso-oauth2"}`. Send the flow ID, command ID, provider ID, exact
   domain and both application landing URLs to `POST /v1/sso/signin-start`
   with the exact Origin and a retained `Idempotency-Key`.
2. Follow the returned authorization URL. The browser returns with the
   original cookies, state, and exact issuer. Successful acknowledged
   callbacks redirect to the stored application URL and deliver session and
   CSRF cookies. Refusal and replay deliver neither; do not log callback URLs.
3. Read the resulting session at `GET /v1/session/get`. Sign out via
   `POST /v1/session/signout` using the exact Origin and the session-bound
   CSRF token. The common routes keep OAuth2 cookie authority separate from
   OIDC, social sign-in, and bearer credentials.

Explicitly check, plan and apply the forward OAuth2 migrations before startup.
An existing OIDC installation keeps its original history; OAuth2 extends the
shared provider and session schema without enabling OIDC routes on a fresh
OAuth2-only installation. To remove the OAuth2 browser routes without changing
installed history, remove `HTTPEnterpriseOAuth2` and keep the native selection.

The [baseline](enterprise_oidc_integration_test.go),
[role-sync](enterprise_oidc_role_integration_test.go),
[first-login](enterprise_oidc_jit_integration_test.go), and
[explicit-link](enterprise_oidc_link_integration_test.go) journeys use a
disposable PostgreSQL primary and controlled TLS provider.

## Optional linked-member SAML sign-in

Select `EnterpriseSAML` with the exact installed provider, organization,
verified domain, provider version, signer generation, mapping version and
tenant HTTPS origin. Reference uses the existing native provider repository,
command coordinator, and primary session authority. It supplies the SAML
wire signer and verifier; do not pass an override. Apply the selected forward
migrations before serving. They retain OAuth/OIDC storage predecessors without
enabling their routes. Give the SAML start its own `Login.RequestKeys`
namespace, separate from provider administration and other sign-in flows.

To register from an offline IdP document, call `saml.ImportIDPMetadata` with
the independently approved entity ID and document SHA-256 digest. Use the
returned entity, Redirect endpoint and certificates in `sso.NewSAMLConfiguration`
before calling the native provider registration operation. Import does not
fetch a URL, activate the provider or replace domain verification.

Select `HTTPEnterpriseSAML` separately for the default SP login and ACS.
Configure the registered IdP Redirect endpoint and exact HTTPS Origin, the
allowed application returns, and the normal Lax session and CSRF settings.
Reference adds the exact navigation admission; do not configure a duplicate
CORS entry. The start is a same-origin document navigation. The IdP posts the
signed response and original RelayState to the exact ACS; the ACS delivers a
normal session and CSRF cookie once and deletes only the dedicated correlation
cookie. The existing session-read and strict local signout routes apply.

Set `HTTPEnterpriseSAML.Metadata` to expose `GET /saml2/{provider_id}/metadata`
for this installed profile. The anonymous HTTPS response is uncached, uses the
shared safe-read quota and includes the exact SP entity, default POST ACS and
current public SP signing certificate. Login and ACS still work with metadata
turned off.

To synchronize provider-owned custom roles on SP sign-in, also configure
`EnterpriseSAML.RoleSync` with the exact installed provider, organization,
mapping version, and signed boolean attribute-to-role rules. Select
organization dynamic roles and apply the shared provider-role histories before
enabling the profile. The provider generation must have been projected by the
native lifecycle. Explicit `true` grants a mapped role and `false` withdraws
that provider's grant. Missing, null, or ill-typed evidence denies sign-in;
application-owned roles and membership are unchanged. IdP-initiated sign-in
does not use this profile. Role sync does not enable any HTTP route by itself.

To prepare unsolicited sign-in for that exact installed provider, configure
`EnterpriseSAML.IDPInitiated` with a bounded `MaximumAge`, a dedicated 32-byte
`ConfirmationKeys` keyring and its `CurrentConfirmationKey` version. Supply
independently generated material and retain old keys until pending
confirmations under those versions expire. Apply the selected forward
migration plan first, then set `HTTPEnterpriseSAML.IDPInitiated` to expose the
route. To turn off the route, clear the HTTP option and keep the native
configuration and installed history. When metadata is also selected,
`/saml2/{provider_id}/idp-init` appears as a separate non-default HTTP-POST ACS,
without replacing `/acs`.

The IdP posts only its signed `SAMLResponse` to `/idp-init`. No SP transaction
or RelayState is required. The arrival sets short-lived confirmation custody,
not a session. The user submits the confirmation page from the same origin
and browser; only then does Reference atomically settle replay custody and
issue the ordinary session and CSRF cookies. The selected profile supports
existing linked members and does not include optional RelayState or JIT.

### IdP-initiated SAML logout

Configure `EnterpriseSAML.Logout` with the installed IdP's exact entity ID,
its approved HTTPS POST response endpoint, and a dedicated 32-byte
`MatchKeys` keyring with `CurrentMatchKey`. Authorize the configured
enterprise service actor for `identity.sso.saml-slo` request admission and
the allowed user resource in that tenant. For a new installation, configure
dedicated `Logout.RequestKeys` unrelated to canonical sign-in. Do not change
the namespace of requests that are still retriable. Apply the selected forward
subject-custody and session-revocation migrations before setting
`HTTPEnterpriseSAML.Logout`. Keep native configuration and prior key versions
while sessions issued under them can still be active. Previously issued
sessions are not backfilled; ordinary local signout still applies.

Register the exact HTTPS `POST /saml2/{provider_id}/slo` endpoint at the
installed IdP. If SP metadata is selected, it advertises this POST binding
only while the HTTP option is on. A signed IdP `SAMLRequest` needs no browser
cookie. It revokes the matched local sessions; only a newly acknowledged
result returns a POST form carrying the signed response for the approved IdP
endpoint. The request may include one `RelayState` value of up to 80 ASCII
letters, digits, hyphens or underscores. The reply echoes that handle exactly;
it never selects a session or destination. Exact retries do not repeat
revocation or return another form. A changed or missing original handle
conflicts. The HTTP switch does not remove native history when turned off.
SP-initiated logout is a separate selection.

### SP-initiated SAML logout

Set `EnterpriseSAML.LogoutStart` with exact SP-origin final destinations and
dedicated `RequestKeys` separate from the canonical sign-in namespace.
With no `RedirectEndpoint`, the start revokes the original local session
without requiring IdP support or mounting a return route. To send a signed
provider request, set the approved HTTPS IdP Redirect endpoint alongside the
native `Logout` custody configuration and select `HTTPEnterpriseSAML.Logout`
for the signed return. The session revocation constraint is expanded and
validated in separate native migrations. Redirect mode also installs the
request and response histories. Apply the selected migrations and check
readiness before turning on `HTTPEnterpriseSAML.LogoutStart`.

Start by POSTing to `/saml2/{provider_id}/logout` with the original session
cookie, exact SP Origin, original `X-CSRF-Token`, one `Idempotency-Key`, and
`{"finalRedirect":"https://sp.example/signed-out"}` for an approved target.
The local result is authoritative before any redirect; only confirmed local
revocation clears the cookies. A provider reply selects the original request
by its signed `InResponseTo` and can release only the original destination.
Clear `LogoutStart` to stop new starts without disabling settlement of
outstanding requests on `Logout`. Keep the installed migrations and key
custody. Local revocation never waits for the IdP. The default Redirect
profile does not carry RelayState.

To use SP-generated RelayState, also set
`EnterpriseSAML.LogoutStart.RelayStateRequestKeys` with a request namespace
separate from sign-in, local logout and IdP-initiated logout. Permit
`identity.sso.saml-logout-relay-issue` for the original user and its request
admission scope, and `identity.sso.saml-logout-relay-settle` for the configured
provider service actor on the original user resource. Keep the native setting
selected, apply the forward `identity_social_kernel` history and check readiness
before enabling the two HTTP operations. This history changes the preparation
trigger without rewriting prior rows. Disabling HTTP preserves installed history.

The signed Redirect includes one 43-character opaque RelayState. Configure
the IdP to return it unchanged with its signed POST response. A missing,
changed or duplicate value does not settle the original request. A fresh
successful settlement can return the original allowlisted destination once;
an exact repeat returns 204 with no continuation. The handle is not a session
or a destination and must not be logged.

## Optional enterprise OIDC provider logout

Select `EnterpriseOIDC.Logout` to install the native provider logout service
and its two additive migration histories. Use `EndSessionEndpoint` for the
installed provider's registered HTTPS endpoint, or leave it empty for local
logout only. `FinalRedirectAllowlist` is separate from sign-in redirects.

Apply the selected migration plan before activating the browser routes. The
plan adds the provider state table and expands, then validates, the session
revocation constraint in separate transactions. It preserves the installed
provider, session, and optional role-sync histories; switching off HTTP
exposure does not remove these schema changes.

For browser exposure, enable `HTTPEnterpriseOIDC.ProviderLogout`. Authorize
the exact keyed start for the original user and the one-time completion for
the configured enterprise service actor. Register
`/sso/oidc/<provider-id>/logout/callback` at the provider with the exact
tenant HTTPS origin. See [HTTP inputs and outcomes](../http/sso/README.md#enterprise-oidc-provider-logout)
and the [PostgreSQL/TLS journey](enterprise_oidc_logout_integration_test.go).
Ordinary `POST /v1/session/signout` retains its local-only contract.

## Optional linked account listing

Set `StoreConfiguration.HTTPAccountList` with the native account query policy
and redaction callback to add `GET /v1/account/list`. This selection uses the
ordinary cookie `HTTPSession` profile and its shared read quota. The current
user's authorized rows contain `accountID`, `provider` and `version`; no
provider credentials, issuer or provider subject are returned. The endpoint
takes no query, request body or idempotency key and does not change the session.
An account with no visible links receives `{"accounts":[]}`. If this selection
is absent, the route and its OpenAPI operation are absent.

The [PostgreSQL/HTTPS example](account_list_integration_test.go) reads an
account linked through the standard browser flow and checks signed-out denial.

## Optional social account unlink

Select `SocialOAuth.Unlink` with a configured password verification target
for `identity.account.unlink`, the corresponding native password-proof
profile, and query and redaction policy. Apply the selected Reference migration
plan before initialization, then obtain the native service through
`FeatureSet.SocialAccountUnlink()`. This selection alone adds no HTTP route.

Set `SocialOAuth.Unlink.HTTP` to add the local-only cookie endpoint under the
same origin as the selected password verification and ordinary session routes.
Authorize both self unlink and its `identity.request-admission` resource for
the selected policy revision.
Use the [HTTP contract](../http/oauth/README.md#local-linked-account-unlink) to
read the account version, verify the current password and unlink. The
[PostgreSQL/HTTPS journey](social_oauth_unlink_https_integration_test.go)
also shows how to sign in again and recover the same result using its key.

For configured OAuth2 providers, `SocialOAuth.Unlink.ProviderRevocation`
selects exact same-origin revocation endpoints. Apply the OAuth PostgreSQL
migration before enabling it. An explicit `revokeProvider: true` response
reports local unlink and a pending provider attempt; it never promises the
provider has revoked the grant. Dispatch the existing
`social_provider.unlinked.v1` event to `FeatureSet.ConsumeSocialProviderUnlink`
alongside the event's other consumers, and schedule tenant-scoped
`ExpireSocialProviderUnlink` for expired custody. No worker starts by itself.
Provider acknowledgement concerns only the submitted refresh token. Refusal
or uncertainty never restores local access, and an ambiguous attempt is not
automatically sent again. Retain the revocation history for cleanup when
disabling the selection.

The [native unlink consumer](social_oauth_unlink_integration_test.go) shows a
real PostgreSQL link followed by fresh password verification, unlink, exact
retry and authorized recovery. It also demonstrates that a failed audit
does not consume the proof or delete the vault, and that the old session
and provider login no longer work after a committed unlink.

## Optional stored OAuth2 access token

Configure `SocialOAuth.AccessTokenRate` with the deployment's direct rate
policy to enable `FeatureSet.SocialProviderAccessToken`. The native service
requires fresh cookie/CSRF possession and current ownership. It returns only
the current stored access credential with its exact scopes and original
expiry. Use and destroy the owned result; no provider call or refresh occurs.

Select `HTTPSocialOAuth.AccessToken` separately for `POST /v1/account/access-token`.
Submit `accountID`, a canonical scope selection and `refresh: "stored_only"`
with one `Idempotency-Key` header and the current CSRF token. The HTTPS
route charges its own trusted provider/IP budget once and hands that admission
to the native owner for the same request; it does not also debit the direct
policy. A committed retry can return only the same still-eligible generation.
The provider metadata and refresh routes remain independently selected.

## Optional stored OAuth2 provider refresh

Select `SocialOAuth.Refresh` with the IDs of configured ordinary OAuth2
providers allowed to refresh stored grants. Apply the Reference migration plan
for both `identity/postgres` and `identity/oauth/postgres` before enabling the
service. This extends the existing social kernel history and installs an
independent OAuth refresh history. Set `SocialOAuth.RetainRefreshHistory` if
you later disable refresh on that installed schema. The migration remains
visible without enabling the service or any route.

Use `FeatureSet.SocialProviderRefresh()` for direct Go access. For a graph with
one configured and selected provider, `HTTPSocialOAuth.Refresh` independently
adds `POST /v1/account/refresh-token`, authenticated by the original cookie,
exact Origin and native CSRF owner. Send `accountID` and the expected
**token** version, not the linked account's aggregate version. No provider
credential is returned. The [PostgreSQL/HTTPS journey](social_oauth_refresh_https_integration_test.go)
shows committed rotation, grant retirement, and retry after an uncertain
upstream result.

Select `HTTPSocialOAuth.ProviderInfo` independently to discover the current
stored token version. Read `GET /v1/account/provider-info?accountID=…` with
the original session cookie. The native policy must allow
`identity.account.provider-info` on that owned account. The response includes
the stored provider ID, mapped provider subject, and `tokenVersion`; it does
not contact the provider or expose tokens. Use the returned token version, not
the aggregate account version from account listing, when requesting refresh.
See the [link/info/refresh journey](social_oauth_provider_info_integration_test.go).

## Optional workload OAuth backend

`OAuthWorkload` selects a configured confidential Basic client-credentials
profile over the real OAuth PostgreSQL owner. Select `HTTPOAuthWorkload.Token`,
`Introspect` and `Revoke` independently for canonical HTTPS routes. The normal
public graph owns native services, migrations, shared strict HTTP admission,
current-authority checks and shutdown; consumers do not implement domain stores
or handlers. No human login, OTP, delivery or device bootstrap is selected.
See the [selected profile and operator walkthrough](OAUTH_WORKLOAD.md).

## Optional selected-account positive authentication age

`ComposeStoresWithOAuthPublicOIDCMaxAgeAccountSelection` adds default-subject
`prompt=select_account` with positive `max_age`, while preserving the explicit
zero-age and absent-age paths. Authentication age is measured from the selected
member B's actual original password proof, never from actor A or a refreshed
session timestamp. Current B completes with the existing enrolled cookie and
target synchronizer; no new sign-in is required. Expired B returns
`login_required` without changing the pending grant and uses the same genuine
B2 sign-in and independent custody headers described below.

The original proof-derived age deadline is checked again after protected waits.
A classified noncommitted age-expiry attempt may resume only the same original
A/B continuation with genuine B2, through the existing durable reauthentication
handoff. This requires the native Kernel's selected-continuation guard support,
not a new schema or authority. The selected Reference migration catalog appends
the existing Kernel v1701 terminal allowance in its counted-preparation history;
readiness checks the actual terminal CHECK literal as well as the recorded
history. Ordinary profiles retain their installed migration bytes. This
constructor remains default-subject; pairwise age is selected separately below.

## Optional pairwise selected-account authentication age

`ComposeStoresWithOAuthPairwiseMaxAgeAccountSelection` selects positive
`max_age` for the confidential registered-sector account-choice graph. It
reuses the existing native selected-age owner: current B uses its original
authentication without another sign-in; expired B requires genuine same-account
B2 under original A custody. Explicit zero and absent age keep their existing
semantics. No sign-in UI, provider, session or alternate workflow is created.

Original client/sector, tenant, nonce/state, redirect, PKCE/scopes and one-use
continuation deadline stay bound. Only successful original Work binds B's stable
mapping, never a new A mapping or a replacement for an already-bound grant.
The original proof-derived age deadline is rechecked after protected waits;
definitive NotCommitted/login_required retains the original continuation for
genuine B2, without extending expiry. Signed `auth_time` is the actual selected
proof's time, and ID-token/UserInfo subjects agree.

Reuse the existing selected-age suffix/readiness and independent confidential
HTTP configuration, including native-only nil HTTP composition. The original
standalone/default-subject constructors and their routing remain unchanged.
See the [real current, expired and post-start HTTPS journey](oauth_pairwise_account_selection_max_age_integration_test.go).

## Optional selected-account immediate reauthentication

`ComposeStoresWithOAuthPublicOIDCFreshAccountSelection` adds the default-subject
`prompt=select_account&max_age=0` profile to the existing native account-selection
composition. It retains the original A session, pending command, protocol values
and deadline while requiring actual native selection of enrolled B and genuine
new password authentication of that same B account. It does not create sessions
or a sign-in UI. Positive-age, pairwise and other selection combinations are not
enabled by this constructor.

After genuine B sign-in changes the ordinary host cookie to B2, POST the original
continuation and existing selection locators to `/oauth2/continue`. Retain the
original account-set container and both enrolled slot cookies. Send
`X-Account-Set-Actor-Slot` with A's original slot (1–8), `X-CSRF-Token` with A's
original synchronizer, `X-Account-Set-Target-CSRF` with enrolled B's synchronizer,
and `X-Account-Set-Reauthentication-CSRF` with B2's new synchronizer. The slot is
only routing: the native owner independently checks original A, enrolled B and
B2 in the original protected Work. Missing or old new-authentication proof
returns `login_required` without replacing the pending grant.

## Optional pairwise selected-account immediate reauthentication

`ComposeStoresWithOAuthPairwiseFreshAccountSelection` adds only explicit
`prompt=select_account&max_age=0` to the existing confidential registered-sector
pairwise account-selection graph. Reuse its exact subject policy, installed
histories and key activation. HTTP remains independently selected.

The original A session and protocol continuation remain authoritative. Actual
native choice authenticates enrolled B1; genuine same-account B2 sign-in after
that continuation was created supplies immediate authentication. Use the same
independent actor-slot, original/target synchronizers and B2 synchronizer
described above. Missing/old B proof, fresh A or the wrong synchronizer cannot
complete the pending grant. Only successful original Work binds B's stable
registered-sector subject; B2 does not replace an existing mapping or renew the
deadline. ID-token `auth_time` is B2's actual signed password authentication time.
See the [real selected HTTPS journey](oauth_pairwise_account_selection_fresh_integration_test.go).
The original standalone pairwise constructor, nonpairwise freshness, absent age
and ordinary routes remain unchanged. Positive selected pairwise age is not
enabled by this constructor; no new migration, Kernel or session owner is added.

## Optional managed public OIDC issuer

Select `OAuthPublicOIDC` in place of the confidential issuer on the primary
password-session and durable admission graph. Enable native public management
and `PublicOIDC`, use an `openid`-only OIDC catalog and retain the configured
Basic OAuth client. This profile does not select confidential OIDC, extra
claims, pairwise subjects, device, introspection or logout.

Apply the normal Reference `oauth-server/postgres` plan before initialization.
The public profile appends the native public-client constraint migration to
the standard browser issuer history. Use a bounded maintenance window for an
installed issuer and replace unaware binaries before enabling issuance. Do
not use the same schema with incompatible OIDC profiles or roll back to
public-unaware binaries after public registrations exist.

Only `HTTPOAuthPublicOIDC` mounts HTTPS. Bind its host to the managed tenant
and select shared rate admission. Use `FeatureSet.OAuthPublicOIDCAdministration`
to install a signing key, let an admitted JWKS read publish it, and then
activate it. Register a secretless `Public=true`, `openid`-only client using
the original manager session, synchronizer and authorization.
The browser uses the normal consent and S256 routes. Token, refresh and
revocation requests use `client_id` in the form without Authorization for
public clients; configured Basic clients retain their original header
method. A fresh OIDC access bearer retrieves only its subject, which must
match the independently verified ID token.
See the [real PostgreSQL and HTTPS journey](oauth_public_oidc_integration_test.go).

Select `ComposeStoresWithOAuthPublicOIDCEmail` to allow current native email
and its verification status on bearer-only UserInfo. Configure both the OIDC
catalog and the managed public scope ceiling with exactly `openid` and `email`.
Apply the existing public issuer history and select `HTTPOAuthPublicOIDC`
separately for HTTPS. The managed client remains secretless and uses S256
and explicit consent. An `openid`-only grant returns only its subject, and
the email-bearing grant stops working after revocation. This profile does not
enable introspection, logout, consent management, or silent sign-in.
See the [public email HTTPS journey](oauth_public_oidc_email_integration_test.go).

Select `ComposeStoresWithOAuthPublicOIDCProfile` for the current native display
name on bearer UserInfo. Use exactly `openid profile` in both the OIDC catalog
and the managed public scope ceiling, and configure the native profile reader
with the installed profile schema. `HTTPOAuthPublicOIDC` still controls HTTPS
mounting. Fresh managed secretless clients keep S256 and explicit consent; an
`openid`-only grant or absent name returns only `sub`. This selection does not
add email, introspection, or logout. See the
[public profile HTTPS journey](oauth_public_profile_userinfo_integration_test.go).

Select `ComposeStoresWithOAuthPublicOIDCLogout` to add RP-initiated logout to
this issuer. Apply the public issuer history, independent native logout
suffix and shared session migration before traffic. Keep the continuation
key available for at least the two-minute handoff. Register exact HTTPS
post-logout redirect URIs through the existing public-client administrator.
Only `HTTPOAuthPublicOIDC` mounts browser routes. Arriving at the end-session
endpoint does not revoke anything; an issuer-local confirmation with the
original session and synchronizer revokes that session and its grants without
affecting other sessions. Public introspection remains disabled.
See the [public-client logout journey](oauth_public_rp_logout_integration_test.go).

Opt into silent sign-in with `ComposeStoresWithOAuthPublicOIDCSilent` and an
explicit `ConsentReuseTTL` between one second and 24 hours. Before selecting
it, pause writers, apply the native consent-expiry history through the normal
Reference plan, and activate only writers with the same selected expiry
policy. Existing NULL expiries are not backfilled. Rollback to a writer
that does not record expiry is not supported.

With HTTPS selected, `prompt=none` on an `openid` authorization request can
return a fresh code from the original current approval and session. Without
them, it redirects with the native `login_required` or `consent_required`
condition. No session or approval is created or renewed by silent sign-in.
Explicit consent uses the original routes, and the ordinary public
configuration does not accept a silent request.

Use `ComposeStoresWithOAuthPublicOIDCBrowser` with
`OAuthPublicOIDCBrowserConfiguration{FreshAuthentication: true}` to accept
public OpenID `prompt=login` over HTTPS. Explicit consent with `max_age=0`
also requires fresh authentication. After `fresh_authentication_required`,
sign in again with the password flow, then submit the original continuation
with the newly issued cookie and its matching synchronizer. The original
deadline still applies. The signed `auth_time` reflects the new password
session, not the initial authorization request. A positive `ConsentReuseTTL`
also enables silent sign-in and requires the same consent-expiry history
described above. Fresh authentication alone adds no migration.
See the [fresh password HTTPS journey](oauth_public_oidc_fresh_integration_test.go).

## Optional authenticated public OAuth client metadata

Use `ComposeStoresWithOAuthOIDCAuthenticatedPublicClientRead` with either
`OAuthConfidentialOIDC` and `HTTPOAuthConfidentialOIDC`, or `OAuthPublicOIDC`
and `HTTPOAuthPublicOIDC`. It appends only
`GET /v1/oauth-server/client-get-public?clientID=<managed-client-id>` to the
selected issuer. The original current password-session cookie is required;
client-management permission and CSRF are not required for this read.

The JSON response contains only `client.client_id` and `client.public`.
The latter reports the genuine registration class, including `false` for a
confidential client. The read uses current issuer-local primary registration
and shared safe-rate admission. It never authenticates the client, discloses
private metadata, or creates session, grant or flow state. Unknown and disabled
registrations have the same not-found result. The ordinary composition mounts
no such route, and the selection adds no migration history.
See the [two-profile HTTPS journey](oauth_confidential_oidc_public_client_integration_test.go).

## Optional managed OAuth client creation

Use `ComposeStoresWithOAuthOIDCClientCreate` with either the managed Basic or
managed public HTTPS issuer. It adds only the keyed
`POST /v1/oauth-server/client-create` operation. Send the original current
fresh password-session cookie, its `X-CSRF-Token`, the exact issuer Origin and
an `Idempotency-Key`. Native owner policy still decides who may create which
registrations.

Leave `OAuthOIDCClientCreateConfiguration` empty to borrow the shared admin
quota from another selected feature. Otherwise supply its admin namespace,
key and durable denial auditor. Apply the issuer and shared atomic rate
migrations before opening the route. Public creation never returns a secret;
a fresh committed confidential creation returns its secret only once. Retry
uncertain work with the same original browser, key and request fields.
The default compositions remain unchanged.

## Optional OAuth dynamic client registration

Use `ComposeStoresWithOAuthDynamicRegistration` with the public-aware issuer
and an explicit native `DynamicRegistrationPolicy`. Apply its registration
migration and provision the initial token through the native PostgreSQL owner
before initializing Reference. Supply the original token through deployment
configuration. Startup verifies the configured custody but never creates or
consumes it.

An in-process operator can call `OAuthDynamicRegistrationAdministration` on
the selected feature set, then `BootstrapInitialAccessToken` with an explicit
expiry. This uses only the configured token through its native owner and
returns no credential. There is no HTTP administration route for provisioning.

Select `HTTPOAuthPublicOIDC` to expose `POST /oauth2/register` over HTTPS.
Send the initial token as a bearer credential. Public registrations return
no client secret; confidential registration requires explicit native policy.
The token authorizes one registration. Its consumed but unexpired custody
still satisfies readiness; registering again requires a separately provisioned
token. Native-only or disabled selection leaves the route unmounted. Disabling
the route does not remove previously provisioned custody or clients. This
feature does not provide RFC 7592 client management.

## Optional managed OAuth client update and deletion

The [confidential email client-update profile](oauth_server_confidential_claims_update.md)
separately selects the email issuer's update operation and matching native
claims-update policy.

Use `ComposeStoresWithOAuthOIDCClientMutations` with one managed Basic or
public HTTPS issuer using its default subject policy. Select `Update` and
`Delete` independently to mount `POST /v1/oauth-server/client-update` or
`POST /v1/oauth-server/client-delete`. Leave `Create` off unless the creation
route is also wanted. No mutation route is mounted by default.

Send the managed client ID and current version, the issuer Origin, the
original fresh password-session cookie and its `X-CSRF-Token`, and an
`Idempotency-Key`. Retry uncertain outcomes with the same original browser,
key and request. The issuer rechecks current native management permission
for every attempt. Neither operation reveals a secret or rotates one.

Update replaces only the selected registration metadata and requires the
matching native update policy and its migration. Delete does not enable that
migration. Apply the issuer and shared administrative rate histories before
serving the selected routes. Reuse an existing shared admin quota owner or
supply the namespace, key and durable denial auditor together.

## Optional OAuth protected resource on the issuer origin

`ComposeStoresWithOAuthResourceVerification` makes the human code exchange
issuer's origin the protected resource of one configured confidential Basic
client. In-process resource reads verify that client's access tokens with
`FeatureSet.VerifyOAuthResourceAccess`, and the same verifier's RFC 9728
document is served at `/.well-known/oauth-protected-resource`. Reference mounts
no protected HTTP resource route of its own. An application that adds one
should answer failed requests with `Server.OAuthResourceChallenger()`: the
`http/oauthserver` `ResourceChallenger` created with the mounted metadata route,
so 401 and 403 challenges carry a `resource_metadata` pointer (RFC 9728
section 5) that fetches the served document. Without this composition the
method returns `UnavailableError`.

## Optional managed confidential OIDC issuer

The [confidential phone profile](OAUTH_OIDC_PHONE.md) separately selects verified
phone UserInfo without adding phone claims to ID tokens or enabling client
claims updates.

Select `OAuthConfidentialOIDC` over the primary password-session and durable
admission graph. Supply the trusted issuer, managed client policy, an existing
configured Basic OAuth client, dedicated token/intent/subject key custody and
a native signing authority. The selected issuer history is independent of
workload, API-key OAuth and device authorization; do not install competing
issuer profiles into the same schema. Apply `oauth-server/postgres` through
the normal Reference migration plan before initialization.

Only `HTTPOAuthConfidentialOIDC` mounts the selected issuer routes. Bind the
issuer host to the exact managed-client tenant and select the shared HTTP
rate store. A trusted operator installs a signing key through
`FeatureSet.OAuthConfidentialOIDCAdministration()`, lets an admitted JWKS
read publish it, and activates the published key. Management uses the actual
session, fresh password proof, authorization and synchronizer; it is not an
HTTP registration or administration endpoint.

An RP discovers the issuer at `/.well-known/openid-configuration`. Navigate
to `/oauth2/authorize` using S256, the configured `resource`, `openid` and
`prompt=consent`. Send the
issuer's native continuation decision to `/oauth2/continue` with the original
session cookie and synchronizer. Redeem the code with `client_secret_basic`,
verify the ID token against discovery and JWKS, and send the access token as an
ordinary bearer to `/oauth2/userinfo`. Refresh and revocation use the same
native client and grant custody. There is no consent UI, device prerequisite,
dynamic registration, pairwise subject, or expanded UserInfo claim set.
See the [PostgreSQL and HTTPS consumer journey](oauth_confidential_oidc_integration_test.go).

### Configured human access exchange

`ComposeStoresWithOAuthConfidentialOIDCHumanExchange(configuration, dependencies,
clientPolicyNamespace)` explicitly selects configured Basic human clients on
this same default-subject issuer. Enable `Protocol.HumanCodeExchange`, mark only
the intended configured `Client.HumanCodeExchange`, and enable owning-client
introspection with the canonical `/oauth2/introspect` endpoint. The selected
client's resource must equal the issuer resource. Managed registrations retain
ordinary code/refresh only; this does not add a management capability.

The native client-policy namespace must differ from session and workload
namespaces. The selected Reference plan appends the exact native
`HumanCodeExchangeMigrationSource` at version 7 after the unchanged issuer
history. Install this suffix under exclusive schema access and retire unaware
writers before enabling the profile. It adds constant-default artifact metadata
and a shape constraint, without a backfill or new source grants. Apply through
the existing bounded Reference migration runner; a failed migration leaves
initialization unavailable. Reverting serving code does not erase the metadata
or undo the installed history. Do not select competing logout/public/pairwise
histories in this schema.

After a genuine S256 code issues access, a trusted installer calls the original
native store's `BootstrapHumanCodeExchangeClient` with the owning Basic
credential and that exact access source. This initializes only the native
per-registration client authority; Reference does not bootstrap, mint authority
or repair it implicitly. Keep pool, keys, session and admission configuration
identical to the selected issuer. Bootstrap is not an HTTP endpoint.

`HTTPOAuthConfidentialOIDC` mounts the combined code/refresh/human-exchange token
route, its exact matching discovery, and owning-client introspection. Exchange
accepts a code-issued opaque access source and the configured target; it returns
the standard access-only response without a refresh or ID token. Refresh-issued
sources, arbitrary actors, other targets, extra claims and membership-aware
delegation are not selected. Ordinary `ComposeStores` still rejects the native
human-exchange configuration; the default routes and history are unchanged.
See the [configured human HTTPS witness](oauth_confidential_oidc_human_exchange_integration_test.go).

For default-subject managed Basic clients with email, explicitly use
`ComposeStoresWithOAuthConfidentialOIDCEmail`. Set both `Protocol.OIDCScopes`
and the managed `ConfidentialOIDCScopes` ceiling to `openid email`. Apply the
same Reference issuer migration history and select `HTTPOAuthConfidentialOIDC`
to expose the native issuer over HTTPS. UserInfo returns the consented email
and its current verification status when present. ID tokens and `openid`-only
grants omit the email claims. This selection adds neither pairwise subjects
nor logout. See the [email HTTPS journey](oauth_confidential_oidc_email_integration_test.go).

For default-subject managed Basic clients with display names, explicitly use
`ComposeStoresWithOAuthConfidentialOIDCProfile`. Set the exact `openid profile`
catalog and managed scope ceiling. Pass the installed native identity schema
and its version through `oauthpostgres.ProfileUserInfoConfig`, and apply the
same Reference issuer migration history. Select `HTTPOAuthConfidentialOIDC`
to mount the issuer. A consented bearer reads the current display name if one
exists. ID tokens and narrower `openid` grants omit it. The selected issuer
does not enable logout, pairwise subjects, or other claims. See the
[display-name HTTPS journey](oauth_confidential_oidc_profile_data_integration_test.go).

Use `ComposeStoresWithOAuthConfidentialOIDCConsentReads` with the default
subject `openid` profile and `HTTPOAuthConfidentialOIDC` to enable own-consent
reads. Apply the same issuer migration history. List with
`GET /v1/oauth-server/consent-list?limit=1` and follow any returned `nextCursor`
using the same limit. Read an exact approval with
`GET /v1/oauth-server/consent-get?consentID=<id>`. Both operations require the
ordinary issuer session cookie and current native own-user authorization.
They do not withdraw or change approvals. See the
[consent-read HTTPS journey](oauth_confidential_oidc_consent_reads_integration_test.go).

Use `ComposeStoresWithOAuthConfidentialOIDCConsentDelete` to select those reads
and withdrawal. Apply its shared atomic rate-limit migration along with the
unchanged issuer history. POST `{ "consentID": "…", "version": 1 }` to
`/v1/oauth-server/consent-delete` with exact issuer `Origin`, the original
fresh password session cookie, and its `X-CSRF-Token`. Do not send an
`Idempotency-Key`. An authenticated repeat of the original version can report
the same native completion. The native consent generation denies associated
grants immediately without enumerating their IDs or revoking unrelated
approvals or the browser session. See the
[consent withdrawal HTTPS journey](oauth_confidential_oidc_consent_delete_integration_test.go).

Use `ComposeStoresWithOAuthConfidentialOIDCConsentUpdate` to select reads
and scope narrowing on the exact `openid email` issuer, with the same issuer
and shared atomic rate history. On `/v1/oauth-server/consent-update` supply
the original fresh password cookie, exact `Origin`, `X-CSRF-Token` and one
`Idempotency-Key`. The native caller's consent ID/version, client ID/version
and resource must match the installed approval; `scopes` must be a strict
subset. Same-key replay returns the original completion, and changing the
intent under that key does not update the approval. Clients must obtain a new
grant for the narrower scope; old grants are not reissued automatically. See
the [scope narrowing HTTPS journey](oauth_confidential_oidc_consent_update_integration_test.go).

To additionally advertise and mount RP-initiated logout, use
`ComposeStoresWithOAuthConfidentialOIDCLogout` with both the HTTPS issuer and
standard email/password sign-in enabled. Configure distinct Lax session and
synchronizer cookies and a continuation key reference in the existing keyring.
Apply the normal Reference migration plan before initialization; it extends the
OIDC and shared session histories without changing installed predecessors.
Register each RP's exact post-logout redirect with the native managed client.
The RP sends the ID-token hint through the browser; the issuer confirmation
ends only the original session identified by that hint. See the
[browser logout consumer journey](oauth_confidential_oidc_logout_integration_test.go).

For managed confidential pairwise clients, select
`ComposeStoresWithOAuthConfidentialOIDCPairwise` with the native
`oidc.SubjectPolicyConfig` and exact trusted single-host registrations.
The configured subject-key envelopes must use the existing Reference keyring
and match the issuer, environment, policy ID and version. Apply the Reference
migration plan, then use the in-process administration handle to install and
activate the configured subject key. Install and publish a signing key as for
the default issuer. The native store supplies the same sector-specific
subject in the ID token and bearer-only UserInfo. HTTP still requires
`HTTPOAuthConfidentialOIDC`; pairwise selection does not enable logout.
See the [pairwise HTTPS journey](oauth_confidential_oidc_pairwise_integration_test.go).

## Optional private browser-session access

Select `ComposeStoresWithOAuthSessionAccess` with one configured public
client, issuer and resource, the primary password-session graph, and the
native signing and capability keys. The profile uses the same durable
admission and consent owners. Apply the Reference migration plan, initialize
the features, and install, publish and activate the signing key through
`FeatureSet.OAuthSessionAccess`. The trusted host drives the native
authorization and explicit consent interaction through that handle.

With `EnableHTTP`, the original browser session can post `{}` to
`/v1/oauth-server/session-token-prepare` with its exact issuer Origin,
`X-CSRF-Token` and an `Idempotency-Key`. Submit the returned `proof`,
`proof_command_id` and `grant_id` to `/v1/oauth-server/session-token` before
expiry using the same session and a separate idempotency key. A committed
retry returns completion only. An unknown outcome never returns a credential.

At the protected resource, call `OAuthSessionAccess.Verify` for the scope
your handler requires, then apply your own resource authorization. The
default verifier reads current primary authority; an explicitly selected
cache retains the native evidence deadline. The session JWT is not an ID
token or a standard OAuth grant. This profile does not mount `/oauth2/token`,
publish discovery, or require device authorization.
See the [PostgreSQL and HTTPS journey](oauth_session_access_journey_integration_test.go).

For human membership-bound access, explicitly select
`ComposeStoresWithOAuthMembershipSessionAccess` with
`OAuthMembershipSessionAccessConfiguration`, the existing session-access
configuration and one trusted `OrganizationID`. Enable native organization
`ActiveSelection` and password bearer sign-in. Apply the complete Reference
migration plan before initialization: organization credential authority and
session selection precede the native private issuance membership sidecar.
The original private issuance versions remain unchanged; existing ordinary
JWTs are not adopted as member credentials.

Use the common `OAuthSessionAccess` handle for consent and signing. After the
real password bearer has selected the configured organization, use
`OAuthMembershipSessionAccess.Prepare` and `SessionToken`, then its typed
`Verify` at the resource. Membership is read by the native organization owner;
tenant identity or a creator's identity does not establish membership. An
explicit cache preserves the original authority deadline and cannot renew it
after removal. This native bearer profile rejects `EnableHTTP`: the existing
cookie/CSRF private HTTP routes remain a separate opt-in profile. Disabling
the member profile is the code rollback; retain its append-only sidecar.

## Optional OAuth device authorization

The [consent-bound device companion](oauth_device_consent_bound.md) separately
selects Go-only pending issuance from existing exact consent and the genuine
session subject, without implicitly approving a device or mounting a route.

The [device walkthrough](OAUTH_DEVICE.md) shows how to enable the native
PostgreSQL profile and independently expose approval and token routes over the
existing password-session backend. Reference supplies the handlers and stores;
the application supplies the verification page, if needed.

## Optional API-key backend

`HTTPAPIKeyVerify` independently mounts current-authority verification of
modern API keys over HTTPS. It requires the native active, uncached, unlimited
permission-narrowing profile and the shared HTTP rate limiter. It never issues
a session. See the [verification walkthrough](APIKEY.md#verify-a-modern-api-key-over-https).

`HTTPAPIKey.Update` independently selects keyed name/permission replacement
through strict password-bearer HTTPS. `APIKeys().Update` exposes the same native
owner with graph startup/tenant/shutdown guards. Current fresh self or explicitly
selected organization management authority is mandatory; grants can only narrow,
and owner, credential and expiry remain unchanged. Responses contain copied
metadata, preserving legacy absent expiry, never a key secret or digest. See
the [update walkthrough](APIKEY.md#name-and-permission-updates).

Select native `APIKey` and independently select `HTTPAPIKey.Create`, `Rotate`
and `Revoke` for self-owned password-bearer keys. Modern issuance remains the
default; explicit `APIKey.LegacyConfiguration` and `ValidateCanonicalKeyID`
add digest-only legacy import and unchanged bare-key verification. Rotation
uses the existing modern issuer. The graph owns the
actual session, risk, transaction, migration and secret-custody composition.
Disabled operations expose no routes or OpenAPI metadata. See the
[configuration and consumer walkthrough](APIKEY.md) for initialization,
original retries and the supported profile.

`APIKey.OrganizationOwned` additionally selects the actual `Organization` owner
and forward credential/key-owner migrations. Independently enable
`HTTPAPIKey.OrganizationOwned` for organization create/rotate/revoke over HTTPS.
User-only HTTP retains a restricted native view even if direct organization
operations are enabled. Creator removal preserves the key but denies that
human's management; another authorized owner can rotate/revoke. See the
[organization-key walkthrough](APIKEY.md#organization-owned-keys).

An explicit `AllowLegacyNoExpiry` in the named verify-only legacy configuration
preserves imported keys with absent expiry. Verification still requires current
authority and original bounded evidence; HTTPS rotation creates a finite modern
successor. Default legacy and all modern issuance remain expiry-bound. See the
[API-key walkthrough](APIKEY.md).

### Exchange a user API key for OAuth access

Select `StoreConfiguration.OAuthUserAPIKeyExchange` over the existing
`APIKey` configuration. Match the OAuth issuer, environment, audience and
tenant to the active modern USER key authority. Register configured Basic
clients for this profile; do not reuse their authority namespace for another
client or subject class. Use a dedicated schema. The configured issuer may
carry static protocol metadata, but Reference does not mount authorization,
discovery or device routes for this selection.

For imported bare SHA-256 USER keys, select
`OAuthUserAPIKeyExchange.Protocol.APIKeyExchange.LegacySHA256` and configure
the actual verify-only `APIKey.LegacyConfiguration` with that exact OAuth
issuer, environment, audience and tenant scope. This selects only the legacy
USER source and its opaque descendants; it does not change modern issuance or
enable modern-key fallback. Use the same native installation and explicit
Basic client bootstrap steps. The HTTPS form preserves the decoded bare
UTF-8 key, bounded to 4096 bytes.

1. Apply the ordinary Reference identity and API-key histories. Install the
   source from `StoreSet.OAuthUserAPIKeyExchangeMigrationSource` with the
   PostgreSQL migration backend's `ForNamespace` and
   `OAuthUserAPIKeyExchangeMigrationNamespace`. Use the native runner: this
   exact history contains a concurrent index and cannot be executed by the
   transactional Reference migration command. No device history is required.
2. Explicitly call `StoreSet.BootstrapOAuthUserAPIKeyExchangeClient` for each
   selected Basic registration, then initialize the feature graph. Missing
   migration history or client authority keeps the selection unready.
3. Opt into the required token, introspection and revocation routes with
   `HTTPOAuthUserAPIKeyExchange`. The token route exchanges a key from the
   selected USER profile or its opaque access descendant. It cannot infer a tenant or
   expand the source scope. Send one `Idempotency-Key` for each issuance
   operation. Allow `identity.oauth-server.token` for the configured Basic
   client's service account on the same-named `identity.request-admission`
   resource; this permission only correlates requests and never enables token
   issuance by that service account alone. A configured Go consumer can call
   `FeatureSet.VerifyOAuthUserAPIKeyAccess` with an opaque access token and a
   required scope under its selected resource policy. No browser session is
   issued by exchange or verification.

To turn off the profile without removing its ledger, set
`RetainOAuthUserAPIKeyExchangeHistorySchema` to the originally installed
schema. A lost response or server-side `503` does not prove issuance or
rollback. Repeat the same key and request to reconcile the original operation;
an already committed exchange returns `invalid_grant` without redisclosing
credentials. Do not use a new key to retry an unresolved exchange.

For organization-owned keys, select `OAuthOrganizationAPIKeyExchange` with
the exact fixed organization and actual organization-enabled native API-key
owner. Install `StoreSet.OAuthOrganizationAPIKeyExchangeMigrationSource` in
the existing `OAuthUserAPIKeyExchangeMigrationNamespace`: versions 1–8 are
the original USER prefix; versions 9–12 extend it. Use the native migrations
runner and explicitly bootstrap configured Basic clients before initialization.
Only `HTTPOAuthOrganizationAPIKeyExchange` mounts the selected routes.

The route uses the original request key and issues opaque access tokens
only. Narrower descendant exchange preserves organization ownership and does
not revive or extend the original authority. A committed retry does not
redisclose a token. The optional typed resource verifier checks current
authority separately. On disabling the owner, keep its complete history
using `RetainOAuthOrganizationAPIKeyExchangeHistorySchema` rather than
advertising only the USER prefix.

Independently select `HTTPAPIKey.Get`/`List` for strict-bearer stored metadata
without enabling mutation routes or secret-rate credentials. `APIKeys().Get`
and `.List` retain startup, tenant and shutdown guards. Get needs no new schema;
select native `APIKey.MetadataPaging` and apply its owned plan before List.
Self and organization paging use separate optional histories, preserving all
installed base/legacy/organization prefixes. Reads borrow the existing
session/MFA/email/passkey safe limiter, including its emergency budget. Only
when none exists supply `HTTPAPIKey.StandaloneRate` explicitly; competing budgets
are rejected. Organization metadata needs both native and HTTP organization
selection. Stored grants/status are historical metadata, not current authority;
reads expose no secret or digest and never verify/debit a key. See the
[metadata walkthrough](APIKEY.md#safe-metadata-reads).

## Optional SCIM Bulk HTTPS

On the existing organization graph, set `StoreConfiguration.SCIMBulk` with
one configured native `scim/postgres` connection, explicit Group and Bulk
limits, and the stable protocol quota namespace/key. Select `HTTPRate` and
use this graph's PostgreSQL pool and envelope keyring. Configure the server's
HTTPS tenant host for the same tenant as the native connection. No other
SCIM routes, sign-in providers or directory workers are installed.

Use the Reference operator migration plan/apply flow for the selected
identity, organization, audit/outbox, SCIM and rate owners. The existing
installed SCIM projection and canonical request histories are reused; Bulk
retains its own forward-only suffixes. After provisioning the actual
organization and its service-account authority, call
`StoreSet.InitializeSCIMBulkConnection` with the same selected runtime.
This explicit call binds only the configured native connection and cannot
create, reset or reactivate authority. Repeat the identical call to recover an
uncertain bootstrap; do not generate a new bearer or connection to retry it.

Once initialized, send the existing bearer to
`GET /scim/v2/ServiceProviderConfig` for the effective limits and
`POST /scim/v2/Bulk` with `Content-Type: application/scim+json` for execution.
Discovery reports PATCH and ETags for versioned Bulk children. It does not
advertise collection filtering or sorting for this bearer, even when separate
managed credentials have those routes.
If used, retain the original `Idempotency-Key` with the exact request for
replay. Disabled selection defaults to no Bulk or discovery route.
To enable fresh User addresses through that same Bulk route, set
`SCIMBulk.UserAddresses = true` at trusted startup. It selects the native fixed
address-aware Schema4 profile, not a request option or additional route. Upgrade
all readers and adopt the matching SCIM root/native modules before enabling it.
With both core flags false, Schema3 remains selected; retained Schema1/2/3
requests keep their original plan,
bound and results even under the selected executor. Older or unselected readers
reject Schema4 rather than downgrading it. No storage migration is added.
For fresh Bulk on ordinary Users with `title` or `userType`, select
`SCIMBulk.UserEmployment = true` instead. It includes the fixed address core and
uses Schema5; retained Schema1/2/3/4 requests keep their original meaning. Do not
set both core flags. See the [employment-aware Bulk walkthrough](scim_bulk_user_employment.md).
To turn it off after installation, clear `SCIMBulk`, retain the database
history, and keep `HTTPRate.AtomicAdmission` set if no other selected feature
requires the installed atomic quota schema. Do not roll back its DDL or clear
retained results.

## Optional managed SCIM connection reads

On a graph with `Organization`, `Session`, and `HTTPRate`, select
`StoreConfiguration.HTTPManagedSCIMRead`. Enable `Get`, `List`, or both. Supply
the current authorization service and policy version for `org:scim-read`,
the native SCIM limits, and stable deployment values for the cursor key and
safe-rate namespace. The graph uses the actual primary session and
organization data; it does not read the retained session cache for these routes.

Use the Reference operator migration flow to plan and apply the selected
`scim/postgres` history, including `identity_scim_managed_connections`. Existing
configured connections are not enrolled as managed connections. Provision a
managed record separately through the native `scim/postgres` owner; this
selection cannot issue, disclose, rotate, or delete its bearer.

Send a current verified session bearer to
`GET /v1/scim/connection-get?connectionID=…` or
`GET /v1/scim/connection-list?organizationID=…&limit=…`. Pass a returned
`nextCursor` unchanged with the same organization and limit for the next page.
Cookies cannot authorize these calls. Either route can coexist with configured
`SCIMBulk`. Clear the read selection to remove its routes and OpenAPI entries;
retain installed migration history.

## Optional managed SCIM reconciliation

Select `StoreConfiguration.HTTPManagedSCIMConnectionReconcile` with the
installed native managed connection profile, `Organization`, `Session`,
and `HTTPRate`. Supply the trusted browser origins and current authorization
for `org:scim-reconcile`. Omit `AdminRate` when an existing feature owns
the shared administrator limiter. Apply the Reference migration plan for
`scim/postgres`, including its retained reconciliation result history.

Send `POST /v1/scim/connection-reconcile` over HTTPS with the current
session cookie, its `X-CSRF-Token`, and an `Idempotency-Key`. A first page
body is `{"connectionID":"…","expectedVersion":1,"mode":"dry-run","limit":128}`.
Use no bearer. A `nextCursor` starts a new page under a new key. For an
uncertain outcome, retry the same body and key; a reconciliation cursor is
not a next-page cursor. The route classifies changes and does not apply
them. Clear the selection to omit the route and OpenAPI entry; retain
installed history.

## Optional managed SCIM Users

The [phone-numbers consumer](scim_phone_numbers.md) uses the same selected User
routes for connection-local directory data, not verified sign-in authority.

Select `StoreConfiguration.HTTPManagedSCIMUsersSearch` independently for
`POST /scim/v2/Users/.search`. Send a managed connection bearer and an
`application/scim+json` SearchRequest body. Native scope, filter, sort,
pagination and projection produce the same ListResponse as User List. Search
accepts no query, cookies, conditional headers, trailers or caller key,
and does not enable root or Group search.

Select `StoreConfiguration.HTTPManagedSCIMUsersList` for `GET /scim/v2/Users`.
Select `StoreConfiguration.HTTPManagedSCIMUsersGet` independently for
`GET /scim/v2/Users/{resource_id}`. User Get returns the native ETag and
accepts `attributes` or `excludedAttributes` projection. Select
`StoreConfiguration.HTTPManagedSCIMUsersCreate` independently for
`POST /scim/v2/Users` with a bounded `application/scim+json` User body. Create
does not accept a caller request key or conditional headers. A committed
creation returns `201` with the native User, ETag and canonical Location.
Select `StoreConfiguration.HTTPManagedSCIMUsersDelete` independently for
`DELETE /scim/v2/Users/{resource_id}`. Supply one strong native `If-Match`
and no caller request key or body. A matching request withdraws the source
contribution rather than deleting the global identity, returns an empty `204`,
and can repeat with the same original precondition without another withdrawal.
Select `StoreConfiguration.HTTPManagedSCIMUsersPatch` independently for
`PATCH /scim/v2/Users/{resource_id}`. Send a bounded `application/scim+json`
PatchOp, one strong native `If-Match`, and no caller request key. Missing and
stale preconditions return `428` and `412` respectively. A successful mutation
returns `200` with the updated native User, ETag and canonical Location. Repeating
the same original precondition and equivalent PatchOp returns the same result
without a second mutation. Like Create, configure the native `BaseURL` as the
effective HTTPS service origin followed by `/scim/v2`.

Select `StoreConfiguration.HTTPManagedSCIMUsersReplace` independently for
`PUT /scim/v2/Users/{resource_id}`. Send the issued bearer, the original strong
`If-Match`, and the complete writable SCIM User as `application/scim+json`.
Omitted optional writable attributes are removed; this is not a PATCH merge.
Success returns the native `200` User, ETag and Location. Missing and stale
preconditions return `428` and `412`. Resubmit equivalent input with the original
precondition to recover the original result without a second mutation. An
explicit `active:false` retires the exact directory membership source in the
same operation; an omitted `active` or `active:true` grants no membership and
does not withdraw one. No caller retry key or cookie authority is accepted.

Send the managed connection's issued bearer, not a session cookie or a
configured Bulk bearer. List supports the SCIM filter, sort,
pagination and attribute-selection parameters accepted by its native owner.
The reads do not enable writes. None of these selections enables discovery or
connection administration. Omitting a selection removes its route and OpenAPI
entry. For Create, the native provisioning `BaseURL` must match the effective
HTTPS service origin followed by `/scim/v2`.

When HTTP managed connection creation is enabled, leave `Native` nil to reuse
its exact managed credential owner. Otherwise supply the matching `Native`
deployment profile; an existing native owner can issue connections
independently of HTTP.
Reference applies the existing managed connection and atomic quota histories.
Delete, Patch and Replace also select the existing organization-owned directory
membership history for source withdrawal. Apply the selected migration plan
before serving these routes, including when enabling Replace on an existing
installation that did not previously select that history.
When Bulk is also enabled, leave the User rate settings empty to share Bulk's
protocol quota; otherwise configure a stable rate namespace and key across
instances. Native authorization and quota admission must succeed before any
Users are returned, created, updated, or withdrawn. When more than one User route is
selected, set native and rate options only on the first selected of List, Get,
Create, Delete, Patch, Replace and Search, in that order. Leave the other selected option
structs empty to share the same owner and quota.

## Optional managed SCIM Groups

Set `StoreConfiguration.HTTPManagedSCIMDiscovery` to select `/scim/v2/Schemas`
and `/scim/v2/ResourceTypes`, including their canonical item GETs. Select
both managed User and Group collection reads first so every advertised
endpoint is available. Discovery reuses their native connection, quota,
and Group member ceiling. It enables neither Bulk nor ServiceProviderConfig.

Set `StoreConfiguration.HTTPManagedSCIMServiceProviderConfig` to opt in to
`GET /scim/v2/ServiceProviderConfig` using the existing managed bearer and
protocol quota. Select at least one managed resource route first. The response
and OpenAPI describe the mounted routes and the effective native page limit.
This option alone does not enable Bulk or password changes. Do not combine
it with `SCIMBulk`, which already owns this endpoint for its Bulk profile.

For `POST /scim/v2/Bulk` with an issued managed bearer, set
`HTTPManagedSCIMGroupBulk` alongside the existing managed provisioning profile.
It reuses the owner's native connection and shared protocol quota. Match
`Policy.MaximumMembers` to any selected Group routes. The request payload limit
must fit both HTTP ingress limits; the response limit must also match the
native policy. The ordinary `scim/postgres` and `identity/postgres` migration
owners install the existing Bulk and request-key histories. Do not select
the preprovisioned `SCIMBulk` at the same time.

This profile accepts Group children only. Co-select managed
`HTTPManagedSCIMServiceProviderConfig` to advertise the exact chosen Bulk limits.
Repeat the original body and optional `Idempotency-Key` after uncertainty; the
native owner reconciles the original processed results from the same connection.
Disabling the route does not erase retained Bulk history or prior results.

Select `HTTPManagedSCIMGroupAndUserDeleteBulk` instead to add acyclic User
DELETE to the managed Group profile. Do not select either other Bulk profile
at the same time. Reference installs the Organization directory successor
history for the original request's membership effects. The same issued bearer,
operation authorization and shared rate budget govern the route. OpenAPI
describes the selected child methods; standard ServiceProviderConfig reports
the effective Bulk limits. Other User writes and cycles involving Users stay
disabled. An exact retry can continue after its own committed withdrawals
without gaining a new authorization window.

Use `HTTPManagedSCIMBulk` for explicit User method selection. Set
`Policy.UserCreate` to let a Group forward-reference a User created in the
same Bulk request. User creation follows the selected managed field mappings
and does not grant organization membership or verify an identifier. Set
`Policy.UserDelete` independently to retain the managed withdrawal behavior;
the Bulk profile installs successor history only for DELETE. This selector
is also mutually exclusive with the other Bulk selectors. Existing admitted
Group and managed DELETE requests keep their original retry identities.

Select `HTTPManagedSCIMBulkWithUserReplace` instead to add acyclic User
PUT to the managed Bulk route. Replace uses a complete writable User and
the child's current strong version. An explicit `active:false` withdraws
only that connection's directory membership source and retains the User
projection. Reference installs the Organization successor expansion after
the existing DELETE history, even when User DELETE itself is not selected.
User POST and DELETE still require their own policy flags. This does not
mount standalone User PUT. Keep the same selected profile and limits while
retrying original Bulk requests.

Select `HTTPManagedSCIMBulkWithUserMutations` to configure PUT and PATCH
independently through `Users.Replace` and `Users.Patch`. PATCH accepts the
standard PatchOp body and a strong child version. A deactivation that advances
an active User withdraws the exact directory membership source in the same
child transaction. Later admitted children can complete without renewing the
original authorization, and an exact retry returns the prior result. Selecting
PATCH installs its forward successor expansion after DELETE and PUT history
without selecting those methods. Standalone routes are not enabled.

Set `StoreConfiguration.HTTPManagedSCIMRootSearch` to select
`POST /scim/v2/.search` independently. Use the managed User/Group native and
rate owner when sharing the feature, and set the same Group member ceiling
as any selected Group routes. A current provisioning bearer must have both
User and Group search authority. The endpoint returns one scoped,
transaction-consistent mixed page; it never returns a partial page.

Set `StoreConfiguration.HTTPManagedSCIMGroupsSearch` to select
`POST /scim/v2/Groups/.search`. Send the issued managed connection bearer and
an `application/scim+json` SearchRequest body. The existing native Group
owner returns the filtered, sorted and projected Group ListResponse. Reuse
the selected managed owner and protocol quota; co-selected Group routes
must use the same explicit member ceiling. Search is independent of Group
Get/List, User Search and mixed root Search.

Select `StoreConfiguration.HTTPManagedSCIMGroupsRead` with `EnableGet`,
`EnableList`, or both. Set `MaximumMembers` explicitly; zero permits only
empty Groups. Send an issued managed bearer. Get returns the original native
Group and ETag. List returns the native filtered, sorted and paged snapshot.
The feature enables neither Group writes nor connection administration.

If a managed User route is selected, leave `Native` and the Group rate settings
empty to share its existing owner and quota. Otherwise, supply the matching
native profile when managed connection creation is not selected and a stable
rate namespace and key when Bulk is not selected. Apply the existing managed
connection and Group projection histories before serving.

Independently select `StoreConfiguration.HTTPManagedSCIMGroupsCreate` to
enable `POST /scim/v2/Groups` using an issued managed bearer. Supply the same
explicit member ceiling as selected Group reads, and do not configure a second
native owner or quota. On success the route returns `201`, the committed Group,
its ETag and canonical HTTPS Location. It accepts no client idempotency key;
Group Replace, Patch and Delete remain unselected.

## Optional directory administration

The [directory User mapping observation](directory_sync_user_mapping_observation.md)
selects configured local User targets from genuine inventory without applying
changes or advancing a checkpoint.

Select `StoreConfiguration.DirectorySync` with the configured tenant,
organization, source connection, and native write-authorization owner. The
graph uses its original password cookie sessions, organization repository and
protected counters. The selected provider must already be enabled for that
organization, and Start must name its exact provider and mapping versions.
Directory administration does not require an OIDC, OAuth2 or SAML sign-in
selection.

First use the existing operator migration plan and apply flow with
`DirectorySync` selected but `HTTPDirectorySync` unset. The native provider
registry keeps its installed history and the directory generation table is
an independent additive migration with a bounded two-second lock wait and no
backfill. Keep both histories and all generation data when disabling HTTP or
rolling back the serving code; do not drop the table or reset its versions.

Then select `HTTPDirectorySync` with the allowed mapped HTTPS origins and the
shared `HTTPRate` backend. When organization HTTP is also selected, omit
`HTTPDirectorySync.Rate` to reuse the same limiters; otherwise supply its
standalone rate configuration without enabling organization HTTP. The server
exposes only opt-in directory Start, Status and Cancel. Retain the Start key
for retry; use the Status generation version and no key for Cancel. Group
Apply remains a separate service-account operation, never a browser route.

To run Group Apply, select `DirectorySync.GroupSource` for the exact
installed provider and SCIM connection, and enable native organization team
lifecycle. Supply the SCIM configuration and the graph's native envelope
keyring. Before enabling the worker, use the operator migration flow for the
selected identity, organization, SSO and `scim/postgres` owners. The graph
reuses the canonical request history already used by SAML and adds the
owned SCIM projections and team grant tables. Leave the installed schema in
place when disabling the feature. Startup never installs or initializes it.

Initialize and populate the connection through the SCIM owner. Set
`DirectorySync.GroupSource.Apply` to an explicit versioned mapping and its
authorization owners when composing the direct worker graph. This freezes one
mapping for the graph lifetime. Select the matching installed provider mapping
version when changing the configuration. Local user and team targets must already exist;
the Group edge must still identify the same local user as its current source
projection. Get the worker from `FeatureSet.DirectoryGroupApply`. `Apply` uses
the opaque Start generation ID, provider, mapping version, the Status
checkpoint and the original ordered child commands. It needs no human
credential and exposes no HTTP route. Retry with the same predecessor and
child IDs; the current Status and Cancel continue to use browser authority.

The same direct worker exposes `ObserveDrift` for one proposed Group child on
a running Apply or dry-run generation. Its service account must be allowed
`identity.sso.directory-sync-inspect-drift` independently of Apply. Use the
current Status checkpoint. The report distinguishes missing or unexpected
source grants from independent local access and from unresolved evidence.
Inspection does not apply the child, advance the checkpoint, or expose a route.

Use `ObserveBatchDrift` to inspect up to 128 explicitly mapped Group edges at
that same checkpoint. Supply the ordered Group children in the same request
shape as `Apply`. The returned classifications follow the input order. An
error returns no classifications, and the report does not authorize repairs.

Use `ObserveInventoryDrift` when the worker does not know the Group or member
IDs. Supply the generation, provider, mapping version, current Status
checkpoint, and Group, User, and direct-member budgets. Grant the service
account `identity.sso.directory-sync-inspect-group-inventory-drift` separately
from Apply or target-known inspection. An incomplete result contains no
partial memberships. Nested references and deleted Groups are not classified
as absent; this preview neither removes access nor advances the checkpoint.

To run User Apply, opt into `DirectorySync.UserSource`. Supply the SCIM
configuration for a User-only graph; if GroupSource is also selected, leave
UserSource.SCIM unset to use that exact same source. User-only does not
require Teams. Run the operator migrations for the same selected owners:
the graph reuses SCIM history and adds the organization membership grant
history. Leave Apply unset while installing or initializing the source.

In the worker graph, set UserSource.Apply to your explicit versioned mapping,
the generation and child authorization owners, and the positive membership
limits for new grants. Select active admission and withdrawal independently.
Use `FeatureSet.DirectoryUserApply` for one exact User delta, with the opaque
Start ID, provider, mapping version, predecessor checkpoint and original child
command ID. Retry with the same request after an unknown result. An exact
inactive revision or delete tombstone withdraws only that directory source;
global identity and independent organization authority remain unchanged.
No Apply route, worker loop, mixed batch or directory role mapping is enabled.

The same worker exposes Go-only `ObserveDrift` at the current running User
checkpoint. Authorize `identity.sso.directory-sync-inspect-user-drift`
separately from Apply. A report compares the exact source revision with the
organization contribution; it does not grant repair authority, modify
membership, or advance the checkpoint.

`ObserveInventoryDrift` on that direct handle forwards the native bounded User
inventory request and result through the same initialized graph, tenant and
lifecycle gate. Supply the actual running Apply or dry-run generation and
current checkpoint, provider, mapping version and `scim.SnapshotBudget`; no
User IDs or proposed deltas are supplied. The native policy must separately
permit `identity.sso.directory-sync-inspect-user-inventory-drift`.
Target-known inspection permission does not permit the connection-wide read.
Native source identities, revisions, classifications, original deadlines and
no-prefix budget/error behavior are preserved. Formatting stays redacted and
JSON serialization fails closed. No configuration, HTTP route, migration,
repair or generation advancement is added.

For bounded native User paging, select
`ComposeStoresWithDirectoryUserPreview(..., DirectoryUserPreviewExpand)` and
apply the selected `scim/postgres` plan through the existing operator flow.
Then select `DirectoryUserPreviewValidate` and initialize the graph. Expand
cannot serve, and Validate refuses missing, changed or dirty native epoch
history, missing source-epoch schema, or disabled or missing epoch triggers.
The original SCIM projection prefix
and independent Bulk history are preserved. Keep Validate selected when
unsetting `UserSource.Apply`; disabling execution does not drop or downgrade
the installed native history.

Obtain the same initialized `DirectoryUserApplyService` and call
`ObserveInventoryDriftPage` to begin the preview. `ContinueInventoryDriftPage`
continues its owner-bound in-process cursor. Both preserve native budgets,
exact source identities and classifications, original generation/checkpoint,
authority and deadlines. The ordinary complete-inventory and Apply profiles
remain unchanged.

Call `RetainInventoryDriftPages(ctx)` on that handle only when encrypted,
server-internal continuation must be retained. Its `SealCursor` and `Continue`
use the graph's existing configured envelope/key and joined native User
executor; callers supply neither keys nor replacement source authority.
Retained bytes are not a client token, checkpoint or permission. A separately
initialized identical preview selection may continue them only while their
original authority and deadlines remain valid. Every operation re-enters its
own graph's tenant/lifetime gate; an old handle cannot outlive or be revived by
a new graph. Errors or closure expose no page, successor or retained bytes.
No HTTP route, ingestion worker, repair, Apply or migration is performed by
these methods; source restoration and current authority remain native-owned.

Group preview has its own `DirectorySync.GroupPreview` selection. Use
`DirectoryGroupPreviewExpand` to plan and install the same native SCIM
epoch if it is not already installed, then keep `DirectoryGroupPreviewValidate`
selected. A Group executor is required to observe or continue pages; the
history alone neither creates an executor nor enables User preview. Both
explicit selections can use the same installed epoch and must be in Validate
before their graph can initialize.

Use the existing `DirectoryGroupApplyService` with its distinct preview
permission. `ObserveInventoryDriftPage` returns a native bounded page and
`ContinueInventoryDriftPage` resumes its in-process cursor. With
`RetainInventoryDriftPages`, `SealCursor` and `Continue` can instead resume
original authority through an independently initialized selected graph.
Retained bytes are private, and no preview call changes source records,
grants, or checkpoints. This does not add an HTTP route.

Leave `DirectorySync.GroupSource.Apply.TargetedUserPreview` false to retain
the whole-User lookup and legacy sealed-cursor profile. With validated Group
preview selected, set it to true to read only the distinct canonical direct
User IDs referenced by each native Group page. `MaximumEdges` still counts
every direct User reference, including repeated IDs, before attribution; both
User-budget fields must fit the native source's configured limits, even for
empty pages or early overflow. Missing Users remain unproven, nested Groups
are never flattened, and overflow yields no prefix or successor.

Rebuild retained-preview graphs with the same explicit targeted selection,
mapping, policies and keys. Legacy and targeted graphs reject each other's
sealed custody. Original source epoch, current permission and deadline checks
remain native-owned. The option changes neither Apply nor the whole-inventory
inspection operation, adds no permission, schema or route, and performs no I/O
during composition. It cannot be selected with Group-preview unset or Expand.

To retain exact last-writer membership provenance and preview previous Groups
without saved member IDs, select `ComposeStoresWithDirectoryMemberInventory`.
Apply `DirectoryMemberInventoryExpand` first, then `DirectoryMemberInventoryValidate`.
Then configure `DirectorySync.GroupSource.Apply` and use the same Go Group
worker's `ObserveRetainedMemberInventoryDrift`. Grant the source account
`identity.sso.directory-sync-inspect-retained-member-inventory-drift` separately
from Apply or positive membership inspection. The provider needs a current
native source projection. This does not backfill older grants, mount an HTTP
route or activate custom roles. To disable the worker on an installed database,
keep Validate selected and unset `DirectorySync.GroupSource.Apply`.

For directory-backed custom team roles, enable native team-role bindings and
select `DirectorySync.GroupSource.Roles`. Leave `Roles.Apply` unset on the
initial graph to select the existing native directory-role migration without
enabling a worker or changing permission reads. Initialize the shared SCIM
source and configure the existing teams and custom-role bindings before use.

Set `Roles.Apply` on the worker graph with the explicit source, local member,
team and role mapping. The SCIM service account needs role-Apply authorization
for the exact generation, plus independent child admission and receipt-query
authorization. Use `FeatureSet.DirectoryGroupRoleApply` with the opaque
generation ID, exact mapping version, predecessor and one original Group
child. A membership-only receipt cannot satisfy role Apply. Retry the same
command on an unknown outcome; a historical retry cannot rewind the cursor.

The same worker exposes Go-only `ObserveDrift` at the current running role
checkpoint. Authorize `identity.sso.directory-sync-inspect-role-drift`
separately from Apply. It distinguishes missing, stale and unexpected role
contributions without granting permission, changing stored grants or advancing
the generation. If the checkpoint or authoritative evidence changes, it returns
no report.

To inspect retained role-backed Group edges without saved member IDs, select
the native provider-source history through `ComposeStoresWithDirectoryRoleInventory`.
Apply `DirectoryRoleInventoryExpand` first, then `DirectoryRoleInventoryValidate`;
only the validated graph exposes `ObserveRetainedInventoryDrift`. The service
account needs `identity.sso.directory-sync-inspect-retained-role-inventory-drift`
independently of Apply and target-known inspection. A source must have a current
native projection. Installing this history does not backfill already-enabled
providers. The preview has no HTTP route and does not change grants.
Keep `DirectoryRoleInventoryValidate` selected after installation. To disable
the role worker without removing its migration history, leave
`DirectorySync.GroupSource.Roles.Apply` unset. Do not switch an expanded
database back to the ordinary `ComposeStores` history.

With the role worker selected, native organization permission checks and any
separately enabled permission-check endpoint use that same live source. A
removed SCIM edge cannot grant permission, even before its withdrawal is
applied to the generation. Independent local and other-source grants keep
their original policy. This role profile adds no route or worker loop.

For a mixed generation, also select `DirectorySync.GroupSource.Mixed`. Leave
`Mixed.Apply` unset while running the operator migrations. This reuses the
SCIM and Group histories and selects the native User membership and successor
histories, even if `DirectorySync.UserSource` is not selected.
If a role profile is also selected, install the separate role successor
history before enabling worker graphs that carry roles into later children.

On the worker graph, set `Mixed.Apply` with an explicit User mapping and a
Group mapping, a role mapping, or both. Each mapping must select the same
provider, connection and version, and the Group and role mappings cannot
claim the same source Group. A role mapping requires `GroupSource.Roles`.
For current permission reads, separately configure `Roles.Apply` with the
matching role mapping; mixed selection alone does not change permission reads.

The configured service account needs `identity.sso.directory-sync-apply-mixed`
for the exact generation as well as original-child admission and recovery
permissions. Call `FeatureSet.DirectoryMixedApply` and pass the opaque Start
generation ID, current predecessor and original ordered children to `Apply`.
After an unknown outcome, retry the same request; the worker verifies the
committed prefix before admitting new children and does not extend its original
source deadline. There is no mixed Apply HTTP route or background worker.

For recovery without caller-retained input, select
`Mixed.Apply.RetainPendingInput` and apply the planned custody migration
in the existing `identity_sso_directory_sync` history before use.
Start the batch with `Apply`. While it is still pending, a freshly composed
worker can call `ResumeGeneration(ctx, generationID)` with the same configured
envelope custody and current service-account authority. The executor verifies
the original prefix, processes only the authorized original suffix, and
erases the retained input on settlement. No browser credential or HTTP route
is involved. To disable the worker's ID-only recovery while preserving
migrations, unset `RetainPendingInput` and select
`Mixed.RetainPendingInputHistory`.

To traverse the configured SCIM source, first select
`Mixed.RetainSourcePassHistory` and apply the Reference migration plan. It
appends the native generation frontier and the shared SCIM inventory epoch
without resetting either history. Then set `Mixed.Apply.SourcePass` and
`Mixed.Apply.RetainPendingInput` on the worker graph. Omit the separate
`RequireSCIMSourceForStart` managed-connection selector: a Start cannot
select both sources.

With directory HTTP explicitly enabled, submit the existing authorized Start
and retain its generation and provider IDs. Fetch the version from Status. The configured
`DirectoryMixedApply` worker uses `AdvanceSourcePassPage` with that exact
predecessor and bounded User/Group budgets, then uses `FinishSourcePass` after
both inventories are settled. On uncertainty, reuse the original request;
inspect the current generation separately rather than advancing speculatively.
Page and finish operations use current scoped service-account authorization,
not the browser credential. Exhaustion covers the selected inventory and
effects, not directory equality or pruning of absent Groups. To turn off
source passes, unset `SourcePass` but keep `RetainSourcePassHistory` selected.

For an ordinary Group source that tracks exact member provenance, optionally
select `Mixed.SourcePassGroupWithdrawalSchema`. Apply
`DirectorySourcePassGroupWithdrawalExpand` first and
`DirectorySourcePassGroupWithdrawalValidate` in a separate migration run.
Use `ComposeStoresWithDirectoryMemberInventory` with
`DirectoryMemberInventoryValidate`, then also set
`Mixed.Apply.SourcePassGroupWithdrawal` and provide an ordinary Group mapping.
Keep the validated histories selected when removing the runtime option.

The existing Start now selects an extra retained-Group phase for new
generations in this profile. After the positive User and Group pages, the
same worker checks the original retained pages. Its service account needs the
separate retained-member inventory inspection permission. A page may withdraw
only an eligible source-owned contribution with an active mapped User and an
absent direct edge. Local grants and other contributions remain independent.
Finish waits for retained-page exhaustion. Reconstruction and retries keep
the original generation, source epoch and deadline. There are no additional
routes or background workers, and ordinary positive-only passes are unchanged.

When only the provider is known, the same opted-in Go worker can call
`ResumePendingGeneration(ctx, providerID)`. It selects the retained original
for that provider on the configured connection and uses the same authority and
cancellation checks. The default worker cannot use either recovery method.

The same retained worker can call `ApplyDiscoveredWithdrawal(ctx, providerID,
budget)` while the provider has an open generation. It discovers explicit
inactive or deleted User evidence within the configured SCIM snapshot budgets
and adopts at most one mapped directory-owned withdrawal. A missing User does
not authorize withdrawal. If the outcome is uncertain, repeat the call for
the same provider with the same scope instead of supplying a replacement child
or advancing the generation. This is a trusted Go operation, not a bulk or
HTTP endpoint.

With retained mixed input and `DirectoryMemberInventoryValidate`, call
`ApplyPagedDiscoveredGroupWithdrawal(ctx, providerID, pageLimit, maximumPages)`
to find one ordinary attributed contribution beyond the first retained page.
Each bound is 1–128. Grant retained-member inspection separately from mixed
Apply. A current active User and an explicitly absent direct Group edge are
required. Retry with the same provider after an unknown outcome to resume the
original before more inventory reads. Independent grants and local membership
are preserved. This Go-only operation does not certify directory convergence.

With retained mixed input, a role mapping and `DirectoryRoleInventoryValidate`,
the Go worker can call `ApplyDiscoveredRoleWithdrawal(ctx, providerID, limit)`.
It selects one role-backed source with an active User and an explicitly absent
direct Group edge. Grant retained role inventory inspection separately from
mixed Apply. Retry with the same provider to recover the original after an
unknown outcome. Independent grants and local membership are preserved. No
HTTP route or connection-wide reconciliation is enabled.

Call `ObserveBatchDrift` on the same Go worker to inspect 1–128 mapped User,
Group and role children at the current running checkpoint. Grant the source
account `identity.sso.directory-sync-inspect-mixed-drift` separately from
Apply. The report is ordered and reflects current state, without predicting
earlier candidates' effects. It never changes access or the checkpoint, and
returns no partial report if the checkpoint or authoritative evidence changes.

## Optional organization backend

`Organization.TeamRoleBindings` additionally selects guarded
`AssignTeamDynamicRole`/`RevokeTeamDynamicRole` after native team-role and terminal
team lifecycle selection. Its separate forward lookup history preserves existing
role/team/direct histories. Existing permission HTTP observes actual team grants,
revocation and membership/lifecycle changes without impersonating the team.

`Organization.DirectRoleBindings` selects guarded original-key
`AssignDynamicRole` and natural exact-binding `RevokeDynamicRole` after native
dynamic-role selection and its independent forward lookup migration. Separately
select `HTTPOrganization.PermissionCheck` for current-member exact-epoch
allow/deny decisions over strict bearer HTTPS and shared safe rates. Neither
selection enables binding mutation HTTP or creates a cached access lease.

Custom roles are explicitly selected with `Organization.Core.DynamicRoles` and
its immutable native permission catalog. Guarded create/get/list/update/delete
and effective permission checks retain native current authority. Five independent
`HTTPOrganization.Role*` flags opt into the bearer CRUD/read routes; native
selection alone exposes no HTTP. See [custom-role composition](ORGANIZATION.md#custom-roles-and-effective-permissions)
for original keys, terminal IDs, optional team inheritance and forward histories.

Teams are selected explicitly through `Organization.Core.Teams`; native APIs
remain graph-guarded. Independently opt-in bearer HTTP routes support team
creation/listing, rename/deletion and membership. Native lifecycle version1
and its forward migrations are required for rename/deletion; exact reads stay
native-only. See [team composition](ORGANIZATION.md#team-membership) and
[team lifecycle](ORGANIZATION.md#team-creation-and-terminal-lifecycle) for
exact versions, original recovery and separate forward migration history.

Local archive/restore is selected through `Organization.Lifecycle` and independent
`HTTPOrganization.Archive`/`Restore` flags. Actual password action proofs and the
native original-key lifecycle owner enforce authority; restored organizations
never revive terminal grants. See [local lifecycle](ORGANIZATION.md#local-archive-and-restore)
for native discovery, request and forward-migration boundaries. External cascade
completion and hard deletion are not claimed.

Invitation expiry is independently selected with
`HTTPOrganization.InvitationExpire` after configuring native registered reasons
and applying its owned migration. See [expiry](ORGANIZATION.md#invitation-expiry)
for the request, natural-repeat recovery and maintenance boundary.

Ownership transfer is independently selected with `Organization.OwnerTransfer`
and, for HTTP, `HTTPOrganization.OwnerTransfer`. It composes the existing
password-action proof, native atomic role transition and original-key recovery;
see [configuration and request contract](ORGANIZATION.md#ownership-transfer).

`HTTPOrganization.InvitationList` independently selects current owner-only
invitation pages with shared safe rates and explicit limit1..100. The guarded
`OrganizationInvitationService.List` exposes the same native read. See
[owner invitation listing](ORGANIZATION.md#owner-only-invitation-listing).

`HTTPOrganization.MemberLeave` separately selects natural-repeat self-leave
with shared safe admission. Guarded `OrganizationService.LeaveMember` and
`RecoverOperation` preserve current self authority and original metadata after
departure; old requests cannot remove readmitted membership. See
[self-leave and recovery](ORGANIZATION.md#self-leave-and-original-outcome-recovery).

Select native `Organization` and independently select each `HTTPOrganization`
operation for verified-password bearer sessions, durable membership and
intended-recipient invitations. See [configuration, migrations and the complete
consumer journey](ORGANIZATION.md). Disabled selections expose no organization
routes or metadata; native selection alone enables no HTTP.

`HTTPOrganization.SlugAvailable` separately selects the tenant-local advisory
candidate read with the shared safe-rate owner. `FeatureSet.Organizations()`
also exposes its guarded native method. Neither requires membership or reserves
a name; current policy/session authority applies and responses contain only a
boolean. See the [slug walkthrough](ORGANIZATION.md#advisory-slug-availability).

`HTTPOrganization.List` independently selects current-user organization pages
with shared safe rates and an explicit limit1..200 (no default). The same
bounded, current-membership/policy-filtered native API is available through
`OrganizationService.ListOrganizations`, retaining graph tenant/drain guards.
See [listing and continuation](ORGANIZATION.md#current-user-organization-listing).

## Optional native passkey backend

`Passkey.TOTP` selects original UV-passkey plus independent confirmed-TOTP
completion through `FeatureSet.PasskeyTOTP()`, using real native owners and
common session read/logout. Native selection enables no new HTTP route. Select
`HTTPPasskey.MFAContinuation` with `Signin` and independently select
`HTTPMFA.PasskeyTOTPVerify` for explicit challenge-only signin and exact
`X-MFA-Variant: passkey` completion. Without that opt-in, generic signin rejects
the native MFA profile. See [the profile and lineage limits](PASSKEY.md#original-passkey-plus-confirmed-totp).

Completed passkey/TOTP sessions can use safe inventory and explicitly selected
`Passkey.SessionManagement` with `TOTP:true` for a fresh action-bound UV label
rename. That selection requires the native TOTP owner and original current
factor/session authority; it does not enable MFA key enrollment/removal or
another secondary-factor fallback. Native selection adds no HTTP route.

For the HTTP completed-MFA inventory/rename profile, independently select
`HTTPPasskey.Inventory` and `HTTPPasskey.SessionUpdate` with that native cookie
management selection, the original graph CSRF keys and shared rates. Use the
completed TOTP session cookie for safe inventory, then a new action-bound UV
assertion for the two-phase rename. Original factor authority and metadata-only
retries remain native-owned. See [the HTTP walkthrough](PASSKEY.md#http-inventory-and-fresh-uv-rename-after-totp).

Independently set `Passkey.SessionEnrollment.TOTP` with the selected transport
and `Passkey.KeyedOptions` to add a key from a completed passkey/TOTP session.
The existing three-phase API requires fresh action-bound UV, preserves original
factor/session and assertion expiry, and returns only metadata on retries.
The new key still requires independent MFA at signin. This native selection
does not enable HTTP enrollment or MFA key removal.

For HTTP enrollment, independently select `HTTPPasskey.SessionEnrollment` with
that native cookie/TOTP selection and safe inventory. Keep password-proof
`HTTPPasskey.Registration` disabled: the shared registration routes select the
three-phase current-session UV workflow explicitly. Original CSRF/Origin,
factor authority and retry custody remain mandatory. See the
[HTTP enrollment profile](PASSKEY.md#http-additional-key-enrollment-after-totp).

Independently set `Passkey.SessionDeletion.TOTP` with `Passkey.TOTP` and
`Passkey.KeyedOptions` for resident-key removal from a completed MFA session.
Fresh action-bound UV and another usable key are mandatory. Removal invalidates
old sessions; surviving-key signin must complete TOTP before original metadata
recovery and read/logout. The ordinary profile remains separate; this selection
adds no HTTP route or secondary-factor fallback.

Independently select `HTTPPasskey.SessionDeletion` with that native cookie/TOTP
owner for the existing HTTP delete/recover workflow; password-proof `Delete`
remains disabled. After removal, discard the old session, sign in with the
surviving key and complete TOTP before metadata-only recovery and logout.
See [the HTTP MFA removal profile](PASSKEY.md#http-resident-key-removal-after-totp).

For a passkey-only backend, explicitly select `Passkey.Standalone`,
`Passkey.Signup`, `Session.Passkey` and durable PostgreSQL admission. The same
sealed construction graph runs with no password, OTP or delivery configuration
and zero delivery-worker arguments. Opt-in signup and discoverable-only HTTP
compose the genuine registration -> read/logout -> fresh signin journey;
`HTTPPasskey.DiscoverableOnly` rejects identifier-based requests without an
email parser. See [the standalone deployment profile](PASSKEY.md#passkey-only-deployment)
for exact configuration, owner migrations and excluded mixed/management modes.

`HTTPPasskey.Conditional` separately selects conditional presentation of
discoverable options, including in that standalone graph. The native facade
also exposes explicit conditional option methods. Request/ceremony mode,
remember choice, expiry and consuming verification remain unchanged; this is
backend option generation, not browser UI. See [the conditional profile](PASSKEY.md#conditional-presentation).

`StoreConfiguration.Passkey` composes the delivered existing-account native
enrollment, identified signin, safe inventory and cookie-CSRF session/logout
owners. `FeatureSet.Passkeys()` retains graph startup, tenant and shutdown
guards. No passkey HTTP route, named HTTP method or UI is enabled implicitly.
See [passkey configuration and consumer journey](PASSKEY.md) for exact scope,
matching keys, selected migrations and the genuine registration-to-passkey test.
Identifier-free resident signin is separately enabled by the trusted
authentication policy's `PasskeyDiscovery`; false retains identified-only
signin. Both modes use the same guarded passkey session read/logout owner.
`Passkey.KeyedOptions` separately enables native original-key options and
metadata-only retry through that handle; it creates no HTTP routes.

`Passkey.Signup` additionally composes native passkey-first account creation.
Supply its distinct `identity.passkey.register-verify` browser-flow config and
protected provider custody keys, leaving their clock/evaluator absent for graph
injection. No email or password is required for the new account. The existing
deployment's enrollment/signin configuration stays explicit and unchanged.
Apply the selected forward migrations, then use `PrepareSignupFlow` ->
`IssueSignupFlow` -> `KeyedSignupOptions` (or `SignupOptions`) -> `Signup` on
`FeatureSet.Passkeys()`. Only fresh acknowledged commitment reveals bearer/CSRF;
retry/recovery returns original metadata, not replacement credentials. Common
read/logout requires `Session.Passkey`; signup itself enables no HTTP route.

Select `HTTPPasskey` separately for cookie enrollment options/verification,
original-flow signin options/verification and safe inventory. Each group is
explicit; identifier-free mode additionally requires both HTTP and native risk
opt-ins. Common session read/logout remains independently selected. The graph
supplies actual native owners, signed device custody, shared rates and exact
email comparison policy, not application-written handlers. `HTTPPasskey.Signup`
separately selects passkey-first HTTP signup when native `Passkey.Signup`,
`Passkey.KeyedOptions`, `HTTPPreAuth` device custody and `Session.Passkey` are
configured. Begin with `POST /v1/session/preauth-issue` method `passkey-signup`,
then use the canonical registration pair with explicit `mode:"signup"` and
the original flow/cookies. Enrollment retains its unchanged proof/session
variant; failure never selects another branch. See [the passkey guide](PASSKEY.md)
for the closed payloads. Browser UI remains outside this HTTP profile.
Independently select `Passkey.Management` for signed-proof label rename, and
`HTTPPasskey.Update` for its cookie endpoint. Retain original retry custody;
the graph appends forward metadata/proof histories without changing signin
authority. See the linked passkey guide for the exact configuration and rollout.
For current-passkey-session UV rename without a password proof, separately
select `Passkey.SessionManagement` and `Passkey.KeyedOptions`, then obtain the
guarded `Passkeys().SessionManagement()` handle. It also works with
`Passkey.Standalone`; its native selection exposes no HTTP routes. Explicitly
select `HTTPPasskey.SessionUpdate` for its two-phase cookie endpoint; it is
mutually exclusive with password-proof `HTTPPasskey.Update`. See the
[passkey guide](PASSKEY.md#current-passkey-session-rename) for the two-phase API.
For additional resident keys without password proofs, explicitly select
`Passkey.SessionEnrollment` with `Passkey.KeyedOptions` and obtain the guarded
`Passkeys().SessionEnrollment()` handle. The graph delegates genuine UV options,
compound authorization/registration options and finalization to native owners;
it supports the passkey-only deployment and enables no HTTP enrollment profile.
See [additional enrollment](PASSKEY.md#current-session-additional-enrollment).
Select `HTTPPasskey.SessionEnrollment` independently for the cookie-only
three-request registration profile. The graph supplies actual session/CSRF and
shared rate owners; no password proof or device cookie supplies enrollment
authority. Signup may share the route pair without sharing its flow authority.
Select `Passkey.Deletion` independently for fresh-proof credential removal;
it requires this graph's actual configured email/password reset recovery owner,
not label management. `HTTPPasskey.Delete` separately enables its cookie-only
endpoint. Removal revokes affected passkey sessions, preserves the original
password session for metadata-only retries and returns no replacement secret.
For passkey-only removal instead, select `Passkey.SessionDeletion` with
`Passkey.KeyedOptions`, then obtain `Passkeys().SessionDeletion()`. The guarded
native handle supplies genuine removal UV options, exact completion and current-
session metadata recovery. Another usable resident ES256 key must remain; no
password/email/OTP fallback is inferred. Install WebAuthn history through
migration 6. Native selection enables no delete HTTP route. See
[resident-key removal](PASSKEY.md#current-session-resident-key-removal).
Select `HTTPPasskey.SessionDeletion` separately for its cookie-only
options/completion/recovery endpoint. The graph supplies the same native owner,
session/CSRF and shared keyed rate admission, not a password proof or device
cookie. It is mutually exclusive with password-proof `HTTPPasskey.Delete`.

## Native secondary-OTP enrollment

`StoreConfiguration.MFAOTPEnrollment` selects pending OTP enrollment separately
from TOTP enrollment, password-origin OTP login and HTTP. Supply configuration,
keys, a consuming MFA OTP policy, templates and the existing external sender;
the graph composes its actual password-proof, session, risk, OTP, delivery and
coordinator owners. `Native.Primary` and `Native.Risk.Evaluation` must be absent.
Session lookup and CSRF keys must match this graph's genuine current sessions.

After applying the selected owned histories and calling `FeatureSet.Initialize`,
use `MFAOTPEnrollment().Enable` with fresh purpose-bound primary proof, original
session/CSRF and an exact existing verified identifier. The result is pending;
only its fresh committed response reveals recovery codes. Destroy that material
after explicit delivery. Use `MFAOTPEnrollmentConfirmation().OtpSend`, run the
selected delivery worker, then call `OtpVerify` with the captured code and
original enrollment custody. Confirmation activates the factor but issues no
login session. Original recovery returns no replacement codes or new authority.

Set `MFAOTPEnrollment.UseStoredLocale` to use the signed-in account's stored
language for fresh pending-enrollment delivery. The graph must also select
`LocalePreferences`. Supply templates for the configured locale chain and
enrollment channel. An absent preference or one outside that chain uses the
configured default; an unavailable preference fails before code generation.
Retry retains the original language and code. Login, active step-up and
replacement do not inherit this selection.

Password-origin secondary login separately selects `PasswordSignin.OTP` and
`HTTPMFA.PasswordOTPSend`/`PasswordOTPVerify`. Its primary returns only a child
continuation; final OTP completion issues the usable session. Enrollment and
login share OTP's configured resend family: retain its original cooldown rather
than resetting it. The graph exposes no enrollment HTTP route implicitly.
Retained handles deny before initialization, outside the selected tenant and
after `Close`, including historical recovery. No domain stores, migration SQL
or replacement authentication engine are supplied by the application.

## Optional anonymous browser workflows

`StoreConfiguration.Anonymous` composes actual native guest signin/read and
optionally deletion/upgrade. It enables no HTTP. The reference graph injects
its counted risk and password-proof owners; applications supply configuration,
keys and bounded policy callbacks, not domain stores or substitute workflows.
`FeatureSet.Anonymous()` retains selected native operations/recovery under the
initialized tenant and shutdown lifetime. Recovery never redelivers credentials.
`FeatureSet.AnonymousPreAuth()` exposes the same guarded native initiation owner
for Prepare/Issue and metadata-only Recover, without selecting any HTTP feature
or changing the existing OTP/password flow profiles.

Use `ComposeStoresWithAnonymousSigninCaptcha` to require provider verification
for guest signin. Apply the selected CAPTCHA evidence migrations and use
`AnonymousService.SigninWithCaptcha` for native calls. With `HTTPAnonymous.Signin`
selected, the same browser route requires a write-only `captchaToken`. An exact
committed retry does not contact the provider or redeliver guest credentials.

`HTTPAnonymous` independently selects `Signin`, `Read`, `Deletion` and `Upgrade`.
Signin adds the named `anonymous` method to `/v1/session/preauth-issue`; Read
extends the existing cookie `/v1/session/get` with explicitly unprivileged guest
metadata. The three mutation routes require one `Idempotency-Key`; upgrade
additionally needs both original cookies/synchronizers and a genuine fresh
password action proof. See [the exact browser contract](../http/anonymous/README.md).
Nil selection exposes no routes, metadata, named method or guest read fallback.

Select the same installed session store as password/OTP composition, separate
guest/permanent cookie names, matching retained lookup/CSRF keys and the common
signed device/exact Origin profile. `Anonymous.Validation.Clock` and deletion's
validation configuration stay absent for graph injection. Upgrade additionally
requires password signin/verification and permanent read/signout selection; its
primary uses cookie custody, `identity.anonymous.upgrade` and the target-session
audience. The graph injects password verification CSRF keys. The finite upgrade
preserves its existing password target and transfers no application resources.
Its issuer cookie must match the permanent cookie policy; permanent reading and
signout must retain its lookup/CSRF keys. Incompatible selection fails before
serving, while retained rotation keys remain supported.

Apply every selected native history through `ReferenceMigrationApply` before
initializing or serving. Anonymous histories append last to the existing kernel,
session, password, MFA, capability, risk, audit and outbox predecessors; they do
not rewrite installed prefixes. Keep the installed session lineage when adding
later profiles. Readiness checks the selected successor constraints as well as
the original migration ledgers. Closing the graph cancels/drains active native
and HTTP work and permanently denies retained handles.

### Explicit abandoned-guest maintenance

Select `Anonymous.Cleanup` independently of `Anonymous.Deletion` and HTTP.
Supply native `anonymouspostgres.CleanupConfig` with this graph's exact
repository/session/global authority and authorization revision/engine, a fixed
trusted service actor, retention evaluator, original keys and bounded batch.
Leave `Cleanup.Clock` nil: the graph supplies its system clock. Construction
does not perform cleanup, install history or create a scheduler/HTTP route.

Apply selected forward expiry histories, then initialize and call
`features.Anonymous()` → `CleanupExpired`. Preserve the random run ID, returned
seek cursor and each original recovery query; `RecoverCleanup` reconciles
unknown outcomes without guest credentials or reexecution. Individual subjects,
not the batch, are atomic/idempotent commands. Held/deferred subjects remain in
observable backlog and are revisited by a later run from zero. Disabled,
uninitialized, foreign-tenant and closed-graph handles deny maintenance.
`TestReferencePostgresAnonymousCleanupWithoutDeletionOrHTTP` demonstrates
genuine guest issuance, expired/pruned history, cleanup and original recovery.
The upgrade-with-cleanup journey also exercises selected successor readiness.

The external-package integration journey is
`TestReferencePostgresAnonymousUpgradeHTTP`: real PostgreSQL bootstrap → target
registration/delivered verification/password signin → guest signin/read → fresh
target proof → guest upgrade → permanent session read/logout. The companion
`TestReferencePostgresAnonymousSigninReadDeleteHTTP` exercises self-deletion.
They supply only declared application policy and external sender/HIBP seams;
the graph supplies actual handlers, migrations, transactions and credentials.
The deletion journey selects no neighboring atomic-rate HTTP feature, and
`TestReferencePostgresAnonymousNativeWithoutHTTP` proves native initiation,
signin, recognition and deletion with no HTTP graph or server selected.
Run from this module with a task-owned PostgreSQL 18 fixture using the existing
`IDENTITY_REFERENCE_POSTGRES_PORT` test input:

```sh
go test -race -tags=integration -count=1 -run '^TestReferencePostgresAnonymous' .
```

Agent runs must also set task-owned disposable Go caches and remove the fixture
afterward. These journeys are selected-profile proof, not UI, provider delivery,
deployment or complete platform/release qualification.

## Email OTP code check

`HTTPEmailSigninConfiguration.Check` adds `GET /v1/otp/check` to the email
signin routes. It composes the native check owner over the graph's own Send
owner, with the code only in the `X-Identity-OTP-Code` header; each call charges
one attempt and one check. `TestReferencePostgresEmailOTPCheckHTTPS` proves a
refused code in the query, a refused request without the header, a foreign
Origin, a correct and a wrong check, and that a checked code still signs in.

## Old-address-confirmed email change

See [old-address-confirmed email change](EMAIL_CURRENT_ADDRESS.md) for the
default-off keyed native and HTTPS stages, their opt-in flags and the actual
PostgreSQL/HTTPS consumer.

## Explicit email OTP password recovery

See [selected email OTP reset](EMAIL_OTP_RESET.md) for default-off native/HTTP
composition, separate expansion and validation, original mailbox-bound browser,
encrypted delivery, code-free recovery and the actual HTTPS consumer.

## Explicit phone/password recovery

`StoreConfiguration.PhonePasswordReset` explicitly composes the native recovery
owner and original target-bound browser; `HTTPPhonePasswordReset` separately
selects its two POSTs and named `phone-reset` preauth method. Both native carrier-
risk acceptance flags are required. This reference profile requires
`DurableAdmission`, native password/session configuration, OTP custody, delivery
and the local keyring. It injects those real owners, independent confirmed-TOTP
verification and the same durable counter state—not application stores.
An optionally selected email reset must use that same session schema; conflicting
combined stores are rejected without changing the email migration history.

The original browser has recovery purpose and zero Remember. HTTP additionally
requires `HTTPPreAuth` with the same signed device/cookie/origin and shared strong
HTTP admission. Install/check every selected native migration through the
existing reference operator APIs before initialization. Nil selection exposes
neither routes nor metadata. A request202 is only an enumeration-safe public
acknowledgment; it is not evidence that a recipient exists or delivery committed.

The consuming native workflow owns canonical reset capability, purpose-bound
SMS, independent TOTP, distinct risk, HIBP/password replacement and atomic
all-session revocation. It never signs in or issues a cookie. Original recovery
remains native, code-free and outcome-only. See the [selected recovery journey](PHONE.md#independently-selected-phonepassword-recovery)
for concrete configuration, original retry and rollback semantics and the real
PostgreSQL/HTTPS consumer commands. Selected-profile acceptance does not imply
real-provider delivery, complete platform qualification or deployment.

## Optional existing-account phone verification

See [phone enrollment and consumer journey](PHONE.md) for native/HTTP selection,
fresh password-action proof, encrypted SMS delivery, counted verification and
code-free original recovery. Phone signup, signin, reset and replacement are not
enabled by this selection. The same guide describes independently selected
phone/password and phone SMS-code login, original target-bound initiation and
the resulting session read/logout journeys.

`PhoneOTPSignin.TOTP` makes SMS-code signin require a confirmed TOTP factor
through `FeatureSet.PhoneOTPTOTP()`. With HTTP signin it also requires
`HTTPMFA.PhoneOTPTOTPVerify`, completed at `POST /v1/mfa/totp-verify` with
`X-MFA-Variant: phone-otp`, and an `OTP.PreAuth` `CallbackURL`. Apply the
native-only `StoreSet.PhoneOTPMFAIndexMigrationSource()` after the Reference
histories. See [SMS code followed by TOTP](PHONE.md#sms-code-followed-by-totp).

## Optional delivered email OTP signin

See [email OTP composition and consumer journey](EMAIL_OTP.md) for native/HTTP
selection, actual queued delivery, counted consumption, known-empty MFA fencing,
browser/persistent sessions and code-free original outcome recovery.

Set `ReferenceConfig.EmailOTPSigninLocalization` to an
`otphttp.SigninLocalizationConfig` to add optional public error text to the
selected `/v1/otp/signin` operation. The existing `HTTPEmailSignin` selection
is required; localization adds no routes. Supply parameter-free
`identity.otp.signin.<code>` catalog messages for every existing public error
code in the canonical `DefaultLocale`. Only one bounded `Accept-Language`
header supplies a preferred response language; saved preferences and cookies
do not select it. Selected errors may add `message`, `Content-Language` and
`Vary: Accept-Language` without changing machine codes, status, native outcome,
recovery or credential handling. Send, historical recovery, successful signin
and phone operations remain unchanged. Nil keeps the original machine-only
errors.

## Optional delivered magic-link authentication

See [magic-link composition and consumer journey](MAGICLINK.md) for native/HTTP
selection, signin-only and optional signup, real queued delivery, scanner-safe
explicit consumption, supersession and session/logout through public owners.

## Optional username authentication

See [username composition and consumer journey](USERNAME.md) for native/HTTP
selection, original registration confirmation, migration order, protected rename
and explicit unsupported profiles. This is backend composition, not a UI.

## Optional email-confirmation hooks

Independently select `Email.Change.Native.ChangeHooks` for managed change links
(including configured TOTP changes), `Email.OTPVerification.VerificationHooks`
for pending-address OTPs, or `Email.OTPChange.VerificationHooks` for new-address
OTP changes including selected first-primary establishment. Nil disables each
selection. The existing native transaction still owns identifier, proof,
notification and session effects. A success-observer error preserves commit and
original recovery while withholding the address; it is not rollback or a reason
to submit another logical attempt. Recovery never repeats observers. No route
or feature is implicitly enabled by supplying callbacks.

Set `PasswordSignup.Native.Verification.Hooks` or
`Email.Verification.Native.VerificationHooks` to an immutable
`email.NewVerificationHooks` selection. The graph passes it to the actual native
owner; no HTTP middleware, new route or implicit feature is added. Nil is
disabled. Change the enclosing native `ConfigurationID` when callback semantics
change and retain original configurations for recovery.

Callbacks receive read-only correlation, not addresses or credentials. Before
may reject before reservation. After observes a fresh known commit outside SQL;
an error retains verification/recovery but suppresses address projection and
following signin. Replay and recovery never retry callbacks. Unknown/rollback
do not invoke After. These existing verification fields do not select OTP or
email-change callbacks.

## Saved language in native Reference

Set `StoreConfiguration.LocalePreferences` with typed error registrations,
catalogs and a nonempty fallback list. Set `CurrentNoticeVersion` to the
version the user must accept before saving. By default the feature uses the
same verified-email, single-factor password cookie session as the Reference
session owner. Set `LocalePreferences.SessionProfile` to
`LocalePreferenceSessionOTP` to use the graph's already selected native
email or phone OTP issuer instead. This does not enable OTP sign-in and
cannot be combined with `LocalePreferenceReadOnly`. Existing
password-authenticated delivery callbacks retain their own password
preference reader. Include `identity/i18n` alongside the baseline owners
in `ReferenceMigrationApply` before using the feature.

Select `LocalePreferenceSessionPasskey` for the graph's explicitly configured
native single-factor passkey session. It requires the existing passkey issuer
and matching cookie, RP and factor authorities. This option does not enable
passkey signin or completed MFA, and cannot be combined with the read-only
locale selector. Existing password-authenticated delivery readers are unchanged.

Select `LocalePreferenceSessionMagicLink` to use the graph's original
single-factor MagicLink browser session. Its matching cookie issuer,
synchronizer and current verified-email authority are required. The setting
does not enable MagicLink sign-in, a second authentication factor or a route.
It cannot be combined with the read-only locale selector; password-based
delivery callbacks keep their existing reader.

Select `LocalePreferenceSessionPasswordTOTP` for the graph's completed
password/TOTP browser session. It requires the matching password and TOTP
sign-in configuration, the original cookie, and a still-current confirmed
factor. Writes also require the original CSRF synchronizer. This setting does
not enable MFA sign-in and cannot be combined with the read-only locale
selector. An ordinary password session cannot use this selection; password
delivery callbacks keep their existing reader.

The current policy must authorize `identity.i18n.get` and
`identity.i18n.set` on the authenticated user's own `locale_preference`
resource as applicable. A write also requires `identity.i18n.set` on the
same `identity.user` for native command admission and recovery.

Set `StoreConfiguration.HTTPLocalePreferences` to explicitly select GET,
PUT, or both at `/v1/i18n/preference`. The endpoints use only the original
cookie of the selected session profile and derive the subject and tenant
on the server. They do not try another session method after denial.
GET returns the saved locale, not the negotiated fallback; a valid session
without a saved preference receives `404 preference_absent`. PUT also needs
the exact configured HTTPS `Origin`, the original `X-CSRF-Token` and an
`Idempotency-Key` generated as a nonzero 128-bit command ID (for example with
`identity.NewCommandID`). The JSON body contains `locale`, `noticeVersion`
and `expectedVersion`; versions are decimal strings, and `"0"` creates only.
An uncertain result must be reconciled with the same key and unchanged body.
The endpoints never write a language cookie. They share the graph's existing
`rate.safe` limiter; configure `StandaloneRate` only if no such owner is selected.

For native callers, bind a request-scoped handle with
`features.LocalePreferences(credentials)`, where `credentials` is an
`i18n/postgres.PreferenceCredentials` with the original session cookie and,
for writes, the current CSRF synchronizer.
`SetPreference` accepts the current notice, a supported locale, an expected
version and a command ID. Use the same command when retrying an uncertain
outcome. `GetPreference` returns the stored value without persisting a fallback.

Call `Resolve(ctx, key, input)` with the tenant, subject and original typed
error. Leave `input.Session` empty. An explicit supported locale comes first,
then the stored language, then the trusted cookie, language header and default.
Continue branching on the original machine code and use the translated text
for display. An unavailable or unauthorized read does not fall back.

The native selection alone adds no HTTP routes. To turn it off without
discarding the installed history, clear both `LocalePreferences` and
`HTTPLocalePreferences` and set `RetainLocalePreferenceHistory`.

To read a saved language with a native OTP, passkey or magic-link session,
choose `LocalePreferenceReadOTP`, `LocalePreferenceReadPasskey`, or
`LocalePreferenceReadMagicLink` in `LocalePreferenceReadOnly.Profile`.
Set `HTTPLocalePreferences.Get` without
`Set`. Use a retained Reference delivery graph with the matching native
session issuer and apply the `identity/i18n` history. Send the original
ordinary session cookie to `GET /v1/i18n/preference`. The selected route
returns `404` when no preference is stored and never treats a language header
or cookie as a saved preference. It does not expose PUT or fall back to a
different session type. To turn the profile off, also clear
`LocalePreferenceReadOnly`.

For admitted account anonymization, select
`UserAnonymization.LocalePreferences` with its active and retained evidence
keys. Keep ordinary locale preferences enabled or retain their base history.
Apply the Reference migration plan for `identity/i18n`, then install
`StoreSet.UserAnonymizationLocalePreferenceMigrationSource()` with the native
PostgreSQL runner in `UserAnonymizationLocalePreferenceIndexNamespace` before
initializing the worker. To prepare or retain this schema without enabling
the contributor, select `UserAnonymization.RetainLocalePreferenceHistory`
and leave its `LocalePreferences` unset.

Trusted dispatch calls `FeatureSet.UserAnonymizationLocalePreferences()`,
then `Contribute` with the exact admitted cascade scope and a bounded batch
size. Legal holds and unfinished batches produce no acknowledgement.
`AcknowledgementStatus` retrieves the store's original signed receipt;
keep its key version available for historical reads. These calls do not
apply the receipt or finalize the account.

To record locale closure with the identity owner, also select
`UserAnonymization.LocalePreferences.EnableOwnerApplication`. Apply the
Reference plan for `identity/postgres` before using `ApplyToOwner` and
`ApplicationStatus`. The cache application schema is a predecessor, but
does not enable Valkey or a cache worker. Select
`UserAnonymization.RetainLocaleOwnerApplicationHistory` to install or keep
that history without enabling locale application. Recording accepts only
the native store's original completion or proved absence. It does not
start background jobs, add HTTP routes, or terminalize the account.

To use the saved language in the existing self email-address lookup, call
`RegisterEmailAddressGetDenial` on that registry before composing the graph,
provide a parameter-free `identity.email.address-get.denied` translation in
the configured fallback catalogs, and enable
`HTTPEmailAddresses.LocalizeGetDenial` alongside `Get`. Do not select
administrative targets. When an authenticated lookup returns its usual
`403` and `error: "denied"`, the response can also include a translated
`message` and `Content-Language`. A saved language takes precedence over
`Accept-Language`; absence uses normal negotiation. Signed-out responses,
rate limits, list reads, and other routes do not change.

To also accept an explicit browser choice and a trusted language cookie,
configure `LocalePreferences.Cookie` with a deployment namespace, dedicated
envelope key reference and lifetime of at most 30 days, then select
`HTTPEmailAddresses.GetDenialLocaleHints`. Use `IssueLocaleCookie` only after
the application presents the current notice and obtains the user's choice;
pass the selected tenant and effective HTTPS origin from trusted routing.
The host-only cookie contains language and expiry, not a user ID, session or
authority. It is bound to the tenant, origin, namespace and notice. Use
`LocaleCookieDeletion` on opt-out; this does not change the durable preference.
No HTTP route issues the cookie automatically.

On the selected lookup, supported `locale` query choice comes first, then the
authenticated saved preference, trusted cookie, `Accept-Language`, and the
configured fallback. An expired or unreadable cookie is ignored. The response
code and existing authentication behavior do not change.

To use the same preference for pending-email verification codes, enable
`Email.OTPVerification.UseStoredLocale`. Select the existing OTP verification
workflow and supply its versioned email template for the supported languages
in `LocaleChain`. The current policy must allow `identity.i18n.get` for the
original session's user. An absent preference or one outside that chain
retains the configured default; a failed read is not treated as absence.
Changing the stored language does not replace an already prepared email when
the caller repeats its original request key. This does not enable HTTP or
change the language of signup, recovery messages, or verification links.

## Opt-in first-password creation

Select `StoreConfiguration.FirstPassword` in a graph with native Email OTP
sign-in, the matching session reader and delivery. Keep sign-in, first-password
step-up Send and keyed Set in separate request-key namespaces under the graph's
authorization policy. Apply the selected native migrations and initialize the
graph before calling `FeatureSet.FirstPassword()`. This selection mounts no
HTTP endpoint.

Use the original authenticated Email OTP session in `Send` and retain the
original committed Send command. After the step-up code is delivered, pass
that command, original session, code and new password in keyed `Set`. A first
commit creates credential version 1 without replacing or refreshing the source
session. Use the same key and exact input for a retry, or use `Recover` with
the original command identity and the current authorized caller. Recovery
does not need the password, code or session bearer.

Transport adapters can use the same handle as a `password.KeyedFirstPasswordService`.
`SetFirstPassword` and `RecoverFirstPassword` delegate to the same native
workflow and preserve its original outcomes and session policy.

## Localized email password-signin errors

Compose the existing `HTTPPasswordSignin` graph, then use
`NewServerWithPasswordSigninLocalization(config, dependencies, features, localization)`
instead of `NewServer`. Supply `passwordhttp.SigninLocalizationConfig` with
a canonical default locale and catalogs using the existing
[`identity.password.signin.<code>` message contract](../http/password/README.md#localized-browser-email-password-signin-errors).
The constructor rejects localization if email password signin is not selected.
It can also be used with the opt-in browser password sign-in CAPTCHA profile.
That profile still requires native CAPTCHA verification; only its public
errors are translated.

Clients can send `Accept-Language` and display the optional JSON `message`
using the reported `Content-Language`. Keep branching on the existing machine
`error`. This opt-in does not change verified sign-in, session or CSRF issuance,
sibling routes, or the ordinary `NewServer` profile. It does not select stored
preferences or localize delivery templates.

## Localized email password-signup errors

Compose the existing `HTTPPasswordSignup` graph, then use
`NewServerWithPasswordSignupLocalization(config, dependencies, features, localization)`
with `passwordhttp.SignupLocalizationConfig`. The HTTP password module defines
the required [signup message IDs](../http/password/README.md#localized-browser-email-password-signup-errors).
The constructor rejects localization without a selected email signup route.
Opted-in JSON errors can include a translated `message` and `Content-Language`.
The original error code, retry and recovery semantics, neutral signup
acknowledgements, and all unselected routes remain unchanged.

## Localized password-reset completion errors

With `HTTPPasswordReset` selected, set
`ReferenceConfig.PasswordResetCompletionLocalization` to a
`passwordhttp.ResetCompleteLocalizationConfig` with a canonical default and
parameter-free `identity.password.reset-complete.<code>` catalog messages.
Clients can use `Accept-Language` to request display text and continue branching
on the original machine `error` and command outcome. Successful reset bodies,
shared Origin denials, and language selection for the reset email are unchanged.
This setting does not enable reset routes or persist a locale preference.

## Localized password-change errors

With `HTTPPasswordChange` selected, set `ReferenceConfig.PasswordChangeLocalization`
to a `passwordhttp.ChangeLocalizationConfig` with a canonical default and
parameter-free `identity.password.change.<code>` catalog messages. Use
`Accept-Language` for optional display text; saved language does not select
it. Machine outcomes, proof and recovery, successful responses, and session
revocation behavior are unchanged. This setting does not enable a route.

## Request-selected signup verification email

On the configured email signup graph, set
`PasswordSignup.Native.Delivery.RequestLocales = true`. List up to eight
canonical supported locales in `PasswordSignup.Native.Delivery.Locales`,
default first, and install an email template for every listed locale under
the selected template ID and version. The existing HTTPS route then accepts
`Accept-Language`; its durable worker sends the selected verification email.
A keyed retry must keep the same effective locale order. Choosing this profile
does not store a locale preference or opt into localized JSON errors. Keep the
original disabled preparation profile for recovery of earlier admissions.

## Original-browser registration verification and signin

Set `PasswordSignup.VerificationSignin` to a native
`passwordpostgres.VerificationSigninConfig` with the existing session issuer/CSRF
and matching email-grant authority/audience. Keep the signup authorization
namespace and selected `Session` read/logout composition consistent. The graph
installs the native email-grant record predecessors and an independent forward
verification-signin suffix; existing history/checksums are preserved.

`FeatureSet.RegistrationVerificationSignin()` provides the guarded native port.
Independently set `HTTPRegistrationVerification.Signin = true` to select the
original-browser profile of the existing confirmation route. HTTP signup
initiation and signed browser-device custody must also be selected. This
registration-only selection rejects `ManagedAddresses`; default/shared managed
confirmation remains verification-only. No extra endpoint is implicitly exposed.

The complete journey is registration, captured delivery, verification, fresh
email-possession signin, primary session read and logout. Both original browser
and persistent remember choices are retained. Verification commits first; later
login denial/ambiguity conserves that known outcome. Replay and metadata recovery
never create replacement credentials. The default selection requires known-empty
MFA; it does not bypass enrolled factors.

### Optional verification-origin TOTP

Set `PasswordSignup.VerificationSignin.TOTP` to a native `MFAChallengeConfig`
with only `totp`, the actual capability issuer, encrypted preparation custody,
bounded lifetime and attempt budget. Also select
`PasswordSignup.VerificationTOTP` with the completion counter policy, independent
comparison key and retained envelope/risk keys. The graph supplies the actual
signup browser keys, verification primary and transaction/session owners.
Pin `PasswordSignup.VerificationSessionLineage` once: `VerificationBeforeMFA`
for a verification-only installation (or a fresh verification-first graph),
`MFABeforeVerification` for an installation that already applied native MFA
session migrations before verification signin. Keep that migration lineage when
selecting other MFA methods later. It describes installed history, not desired
factor policy. New verification-TOTP composition rejects an omitted lineage;
an incorrect lineage fails compatibility rather than rewriting applied history.

`FeatureSet.RegistrationVerificationSignin()` then returns `Challenge` rather
than an authenticated session for a genuinely enrolled factor. Preserve its
original proof and immutable deadline; complete through
`FeatureSet.VerificationTOTP()` with the original signup browser/pre-auth ID,
challenge ID, enrolled factor and actual code. The resulting email-possession
MFA session supports the ordinary session read/logout ports. Wrong codes share
the original budget; current parent/account/identifier/factor/policy changes
deny. A failed or ambiguous child cannot undo committed email verification.
Metadata recovery cannot replace lost credentials or restart their deadlines.

HTTP is separately opt-in: `HTTPRegistrationVerification.Signin` selects
confirmation, and `HTTPMFA.VerificationTOTPVerify` selects completion. Pending
confirmation returns `signin.challengeRequired`, its ID/method/expiry and
reveal-once `X-MFA-Token`, without an authenticated cookie or synchronizer. Send
the proof, challenge/factor/pre-auth IDs, code and original callback to
`POST /v1/mfa/totp-verify` with the original browser/device cookies and exactly
`X-MFA-Variant: verification`. Omitting that header never selects this owner.
Only successful completion delivers the session cookie and `X-CSRF-Token`.
Native selection alone exposes no route. Secondary OTP, recovery, WebAuthn and
trusted-device completion are not selected by this TOTP-only configuration.

## TOTP-protected primary-email change

Select `Email.TOTPChange`, `Email.Change` and
`MFAEnrollment.ActiveStepUp.EmailChange` with matching proof audience and
`email.RequirePrimaryAddress`. The account must have a genuine verified primary
and confirmed TOTP enrollment. The shared graph supplies the original factor
proof, session, authorization, transaction, delivery and forward migration owners.
Apply the selected migration plan before serving; populated rows are preserved.
The source may be a retained password session or a genuine password/TOTP or
password/recovery session. Both the source session's original factor and the
fresh action proof's factor remain subject to current-authority checks.

Obtain an active-TOTP proof for exactly `identity.email.change-request`; submit
it with the original session and CSRF custody to the keyed change request.
Deliver the new-address link through the ordinary sender, validate it without
consumption, then explicitly confirm. Promotion, old-address notice and required
session effects are atomic. No replacement session or auto-signin is issued.
The link cannot outlive original proof age/expiry/session validity; revocation,
enrollment or factor-generation changes deny, even with a newer valid login.
Exact retries and recovery disclose only original metadata, not fresh secrets.

HTTP is independent: select `HTTPMFAActiveStepUp.Purposes` containing that exact
purpose and `HTTPEmailRequests.ChangeRequest`/`ChangeConfirm`. Send the proof ID
returned by `/v1/mfa/totp-verify` with `X-MFA-Variant: step-up`, then use the email
endpoints with the original cookie, CSRF and idempotency key. Native selection
alone exposes no route. This profile does not select initial-primary change,
new-address OTP, other factor methods, privacy or login.

Administrative email removal is independently opt-in. Set
`Email.Removal.Primary.AdministrativeTargets` for the native owner, and separately
`HTTPEmailRequests.AdministrativeRemovalTargets` with `AddressRemove` for HTTP.
HTTP selection requires native selection. Supply an actual authorizer granting
the exact actor/action/tenant/target, not a role string or client override.
The actor retains their original fresh password/session/CSRF; both accounts must
have authoritative known-empty MFA for this selected profile. Target signin/reset
eligibility, token retirement, session invalidation and audited pending cascade
admission commit together without changing the actor's session. Empty target
preserves self behavior; native selection alone exposes no HTTP capability.

For the runnable PostgreSQL registration/verification/signin/session/logout
backend, see [BASELINE.md](BASELINE.md). It is an explicit local profile, not
a UI, production deployment or whole-platform release.

## Selected native email management

`StoreConfiguration.Email` independently selects `Verification`, `Change`,
`Addresses`, `Removal`, `OTPVerification` and `OTPChange`. `FeatureSet.EmailVerification()`, `EmailChange()` and
`EmailAddresses()` expose only their selected native workflows; none enables an
HTTP route. An empty selection or missing required authority fails construction.
Handles require initialized graph custody and an allowed tenant, and deny after
graph shutdown without taking ownership of the supplied PostgreSQL pool.

### Primary-email OTP replacement

Select `Email.OTPChange` with `EmailOTPChangeConfiguration` alongside actual
`Email.Change`/old-address notice and password-session composition. Its policy is
email-change, with its own request-key namespace, retained password-session keys,
existing comparison domain and code template. Apply selected migrations and
initialize the graph before `FeatureSet.EmailOTPChange()` calls.

With `Email.OTPChange.UseStoredLocale` enabled, select `LocalePreferences`
and supply a code template for every entry in `Email.OTPChange.LocaleChain`.
The saved supported language selects the new-address code template; missing or
unsupported preferences use the default. Changing the preference after a send
does not change the original queued message on a same-key retry. The notice to
the previous address stays under its existing policy.

The native journey is the existing keyed fresh-password change request, an
independent `EmailChangeRequest` naming that committed command/candidate, captured
code delivery and consuming `EmailChangeConfirm`. Success replaces one genuine
primary, notifies its original old address after confirmation, and invalidates
old identifier-bound sessions. `RecoverEmailChange` observes original metadata
under its distinct current disclosure permission without comparison or effects.
To establish a first primary for an account with exactly one verified email and
no primary, additionally set `Email.OTPChangeInitialPrimary = true` and select
`email.PrimaryOrSoleVerifiedAddress` on the original change owner. The old
verified mailbox and its identifier/verification history stay unchanged; the
new address becomes the sole primary with the same notice and session effects.
Neither setting alone enables this transition. Default selection remains
genuine-primary-only. Stronger-factor and auto-signin variants are not enabled.
This native selection alone exposes no HTTP capability. Independently set
`HTTPEmailOTPChange` with `HTTPEmailOTPChangeConfiguration` to select the three
[public OTP change routes](../http/otp/README.md). Supply exact HTTPS Origin,
the existing browser-device policy and policy revision. Native change/notice,
session and strong `HTTPRate` storage are required, not their other HTTP routes.
The graph owns limiter shutdown and selected rate migrations. Nil HTTP selection
advertises no route or OpenAPI capability. The documented handlers can also be
composed directly without the reference server.

### Pending-email OTP verification

Select `Email.OTPVerification` with `EmailOTPVerificationConfiguration` and call
`FeatureSet.EmailOTPVerification()`. The native graph supplies actual OTP,
session, factor-authority, risk, delivery, audit/lifecycle and migration owners.
Configure email-verification attempt policy, the existing comparison domain,
retained session keys matching the password issuer, explicit freshness,
`CurrentAttemptKeyVersion`, dedicated request-key namespace/intent keys and a
selected code template/locale. OTP signin and link HTTP routes are not required;
original known-empty factor authority must come from real account creation.
Apply the graph's selected migrations, then initialize custody before use.

The consumer journey is registration/verification/password signin, managed
pending address addition, independent delivered OTP Send, code completion and
verified-address projection. Addition retains its fresh password admission;
verification Send does not demand a second password proof. Success invalidates
old identifier-bound session authority and issues no replacement session.
Known-empty MFA, self-user and pending-nonprimary are explicit scope limits.

Independently select `HTTPEmailOTPVerificationConfiguration` for the three
[public OTP routes](../http/otp/README.md). Configure exact HTTPS Origin, actual
existing browser-device policy and current policy revision. Native email OTP,
session and `HTTPRate` storage are mandatory; their other HTTP routes are not.
Nil selection advertises no route/OpenAPI capability. Simultaneous
`HTTPEmailSignin` selects a conflicting Send profile and is rejected, not merged
or silently weakened. The selected migration source includes OTP consuming
custody even with `OTP.Signin=nil`; later selecting signin preserves installed
shared history. The graph owns limiter shutdown but borrows the primary pool.

Preserve original Send keys and completion recovery metadata. Recovery reports
committed/noncommitted/unknown original history under current authorization,
without comparing/debiting, returning an address or renewing executable authority.
Do not resubmit a completion to recover an uncertain commit.

Set `EmailManagementConfiguration.Keyed` explicitly for durable request
correlation. The corresponding handle's `VerificationSendKeyed`,
`VerificationResendKeyed` or `ChangeRequestKeyed` takes the native request plus
its original `identity.IdempotencyKey`. Add/change use empty command/address IDs;
resend keeps the exact pending address and leaves command ID empty. The kernel
chooses and retains the winning command, and the native owner retains original
encrypted authority/intent before execution. Matching retries return original
metadata without another message, even when the original proof is spent.
Unselected and wrong-profile calls deny; no call falls back to unkeyed work.
Request-key query policy uses the graph's policy revision. Existing selected
kernel histories already include request-key/preparation support. This native
selection does not create request HTTP routes.

The storage-neutral `FeatureSet.EmailVerificationRequests()` and
`EmailChangeRequests()` ports use the same selected keyed native owners. They
accept email-owned requests without a caller-selected command ID. Preserve the
original idempotency key, signed password proof, session cookie, synchronizer,
callback and candidate on retry; do not replace an uncertain request.

Explicitly select `HTTPEmailRequestsConfiguration.VerificationSend`,
`.ChangeRequest` and/or `.ChangeConfirm` for their canonical routes. Request
routes require native keyed management and cookie password-proof custody, not
the HTTP password-verification route. Configure the trusted HTTPS `Origin` and
current `PolicyRevision`; confirmation also requires the trusted service
`ActorID`. Change uses new-address possession plus required old-address notice.
The graph borrows existing strict rate owners, guards the entire request lifetime
including proof reads, and exposes no disabled route or OpenAPI operation.
For add/resend confirmation also select `ManagedAddresses` as described below.

Separately set `HTTPRegistrationVerificationConfiguration.ManagedAddresses`
to accept both signup and managed-add links on the single existing verification
route. It requires native `Email.Verification` and matching issuer audience,
signer/resolver, limits, skew, revocation and retained replay custody. Both
owners retain their bounded trusted clock policy and independently check current
authority. The graph authenticates the original signed profile before choosing
one owner; no source failure falls back to the other. False preserves signup-only
HTTP behavior. This flag selects no add/resend/read/change/removal route.

Select `HTTPEmailAddressesConfiguration.Get` and/or `.List` separately for native
reads. To enable administrative targets, select
`Email.Addresses.AdministrativeAudit` with a positive acknowledgement budget
within `Email.Addresses.Native.MaximumDuration`; the graph constructs the existing
PostgreSQL audit adapter using its borrowed pool and installed audit migrations.
Independently select `HTTPEmailAddressesConfiguration.AdministrativeTargets`
to accept and advertise `targetSubjectID`. Native-only selection opens no route,
and HTTP selection without auditing fails startup. The actual authorizer must
grant actor/action/tenant/target; configuration is not a permission. Required audit
failure withholds data; self reads remain unchanged. No new store, worker,
credential or mutation is introduced.

The default HTTP profile remains
cookie-authenticated self reads. Native `Email.Addresses` and session composition
are required, but HTTP session routes are not. Existing HTTP session/MFA-list safe
routes lend their actual limiter, including its emergency budget. Leave
`StandaloneRate` nil when borrowing; otherwise provide its explicit bounded
fallback recorder, namespace and capacity. Conflicting budgets fail construction.
Unselected reads have no route or OpenAPI capability. The selected read profile
has no administrative target override, bearer fallback, refresh or mutation.

Management requires selected password verification with its exact email action
and audience, known-empty MFA, original current session authority and encrypted
delivery. The graph supplies the actual proof, protected counter, risk, template
and delivery owners. The provider evaluator and protected counters must use the
same immutable risk policy, not independently constructed copies with matching
version numbers. Password screening must use that risk revision too. Cookie
management uses the existing password verification synchronizer keys; it has no
CSRF-free fallback. Address reads separately require explicit canonical-ID and
disclosure policy and use the graph's actual authorizer and primary repository.

Add/resend creates a pending address and delivered verification link, not a
session. Resend enforces the original committed cooldown and invalidates the
predecessor only on commit. Primary change verifies the selected new address,
applies the configured session effects and queues the original old-address
notice. Native typed recovery retains original metadata without repeating effects
or replaying credentials. Apply the selected forward histories with the existing
operator migration API before initialization; installed native prefixes are not
rewritten. Stronger-factor profiles remain separate unfinished work. Selected
local runtime proof does not imply whole-unit qualification.

For safe removal select `EmailRemovalConfiguration` and call
`FeatureSet.EmailRemoval()`. Actual `PasswordVerification`, `PasswordSignin`,
complete `PasswordReset`, session and known-empty MFA authority are required.
The graph supplies native proof, risk/counters and key owners. Native config
defines reuse, original request custody and complete pending cascade policy.
For explicit primary replacement, use the native request's
`ReplacePrimaryWithVerifiedEmail` disposition and `ReplacementPrimary` with the
exact surviving verified address ID and both versions. Promotion commits with
removal and does not renew verification age; HTTP exposes the same closed profile.
Authority scopes/material limits must be compatible. Retain signed targets on
new verification grants; unclassified live history denies removal.

Separately enable `HTTPEmailRequestsConfiguration.AddressRemove` with trusted
HTTPS Origin/current revision for its canonical route/OpenAPI; other request
flags may stay false. It borrows the keyed secret limiter and includes original
proof reads in graph cancellation/draining, with no authentication issuance.
Selected operator migrations install the native forward cascade suffix without
rewriting populated baseline history. See the
[wire example](../http/email/README.md#safe-self-removal). Pending cascade
correlation is not asynchronous consumer closure.

## Native password/secondary-OTP login

Select `PasswordSigninConfiguration.OTP` with `PasswordOTPConfiguration` and
explicitly include `"otp"` in `MFAChallengeConfig.AllowedMethods`. The graph
supplies the actual password primary, child issuer, original browser, session,
OTP codec/store and encrypted delivery owners. Call `FeatureSet.PasswordOTP()`
for native sending, verification and original-command recovery. Its retained
handle observes the same startup, tenant and shutdown admission as other
features; selecting TOTP alone never enables this handle.

`HTTPMFAConfiguration.PasswordOTPVerify` separately selects the native password-
origin `POST /v1/mfa/otp-verify` route and closed OpenAPI contract. Supply the
existing original-flow/device HTTP graph and verification-rate namespace/key;
missing native OTP dependencies fail construction, including recovery-only
graphs. It selects no OTP-send/enrollment route or TOTP fallback. The native
`OtpVerificationRateSource` authenticates exact retained input before mutable
state, preserves the original signed quota interval and exports zero metadata
on conflict, unavailable authority or cancellation. Rate metadata cannot grant
factor authority or issue a session. The selected email OTP consumer journey is
covered through actual native enrollment/delivery/confirmation, opt-in HTTP
send/verify, public session read, replay and factor-authority invalidation. This
does not qualify all MFA profiles or the complete reference backend for release.

Select `HTTPMFAConfiguration.PasswordOTPSend` independently for
`POST /v1/mfa/otp-send`; it borrows the graph's native password/OTP owner and
existing delivery-IP/destination limiter. It requires the same original
flow/device graph but no verification-rate configuration when sending alone is
selected. One unchanged initiating key maps through native request preparation;
HTTP never invents a command or chooses a recipient. HTTP 202 reports queued
metadata, not provider delivery or an authenticated session. Select verification
separately for delivered-code completion. Enrollment remains a distinct public
native workflow and is not implicitly exposed by either login route.

Configure a consuming `otp.PurposeMFA` policy, selected template/locale,
request-intent custody, original attempt-key version, protected counter/evidence
keys, and stable send/completion configuration IDs. Retained password-flow keys
must match the existing OTP store's browser-key versions/material. The OTP
issuer reuses that store's lockout/digest key identities rather than creating
another startup authority. Construction enables no HTTP route or enrollment.

The public migration plan/apply graph contributes independent OTP factor/send,
counter and session suffixes. Existing TOTP/recovery storage predecessors are
installed under their original namespaces without enabling those APIs; shared
MFA management allocations remain available. `FeatureSet.Initialize` registers
the actual OTP issuer before admitting calls. Real bootstrap/retry and later
TOTP selection are covered. The selected enrollment/login/HTTP acceptance below
uses supported native services and selected handlers; it is not proof of the
complete reference server's account/password/session operational baseline.

`NewPasswordOTPLoginSendService` composes a concrete `password/postgres`
`SigninService` selected with `MFAChallengeConfig.AllowedMethods = []string{"otp"}`
and a concrete `otp/postgres.MFALoginIssuer`. It requires a confirmed OTP factor;
pending enrollment, TOTP fallback and an unverified address cannot substitute.
Construct its intent custody with `NewPasswordOTPLoginSendConfig`, then select
the actual session/profile, cookie keys, issuer, coordinator, protected risk,
counter owner, keyring and exact origins. Change `ConfigurationID` whenever
borrowed policy callbacks or signing semantics change; retain original keys
and configuration for recovery.

Install the selected password-primary/continuation, browser, OTP/send-family/
issuance, request preparation, protected counter and delivery histories, including
`MFALoginSendCounterMigrationSource` and `OTPLoginSendMigrationSource`, and
initialize the native OTP issuer. The continuation records its exact committed
send/factor together with OTP/delivery effects, without renewing its scope,
version or shared attempt budget. Verification restores that source rather than
accepting a caller-selected recipient, factor or replacement challenge.
`OtpSend` accepts the actual issued child and original browser cookie, an enrolled
factor/channel and a request key. Its caller resource is `identity.mfa-continuation`
with the child ID. `RecoverOtpSend` instead requires the original command,
actor, anonymous browser flow and factor record, with an `identity.anonymous-flow`
caller resource. Recovery requires no proof/cookie and discloses no code.

The original OTP account/destination resend window spans enrollment and login:
confirmation or a new child does not refill it. Queue commitment is not provider
delivery or factor verification, and never issues a session. Run the actual
delivery worker with the configured bounded email/SMS sender. This standalone
native sending constructor alone does not select graph features or HTTP routes.
`NewPasswordOTPLoginCompletionService` adds actual verification and atomic
session/CSRF issuance. Unknown outcomes, matching replay and recovery withhold
credentials; original password freshness, remember policy and factor authority
remain bound. Use the selection above for graph-owned native composition;
OTP login sending/verification transport is selected as described above;
enrollment/confirmation use their supported native public APIs. No enrollment
HTTP route is implied. Full reference-server and remaining MFA qualification
are separate from this selected consumer proof.

The cross-owner journey is in `integration/password`. With the documented
disposable PostgreSQL fixture and candidate module wiring, run:

```sh
go test -race -tags=integration ./integration/password \
  -run '^TestSecondaryOTPPasswordLoginHTTPIntegration$/native-mfa-primary/public-enrollment/public-otp-enrollment$' -count=1
```

It uses the real password/factor/OTP/session/transaction owners and PostgreSQL
strict quotas. Only the declared external email sender captures generated codes;
no fixture supplies a fake domain store or issues an invented authentication grant.

## Selected native and HTTP disable

Set `MFAEnrollmentConfiguration.Disable` with `RecoveryPathEmail` and bounded
factor/primary maximum ages, alongside native `ActiveStepUp` and complete
`PasswordReset` request/completion/HIBP/delivery selection. Leave its Primary,
Sessions and Recovery unset: the graph supplies actual native owners and rejects
application substitutes. Obtain `FeatureSet.MFADisable()` after graph startup.
One/all targets and original disable-purpose proof require no private SQL query.
Fresh one-target results include safe unexpired pending siblings captured in the
protected transaction; those siblings and their recovery custody are untouched.
All-target retires them and returns an empty remaining set. Retained outcome
recovery/replay returns no fresh projections.

Set `HTTPMFADisable` separately for HTTP with exact native origins and explicit
shared-rate namespace/key. Native disable alone selects no route or metadata.
Authenticated TOTP HTTP may independently select `identity.mfa.disable`; neither
step-up HTTP nor factor-update HTTP is a mandatory disable dependency. Selected
histories append MFA v11 and session disposition v3 without rewriting prefixes.
Calls and retained handles obey graph startup/drain/shutdown and exact tenant.
Current scope is sole active TOTP plus bounded pending siblings/email recovery;
general multi-factor replacement, trusted devices and administrative recovery
remain unfinished. The reference acceptance crosses disable and actual emailed
password reset/delivery/completion into replacement-password login.

## Phone/password MFA over HTTPS

With `PhoneSignin.TOTP` and `HTTPPhoneSignin` selected,
`POST /v1/phone/password-signin` answers an enrolled account with a
challenge-only result and a reveal-once `X-MFA-Token`; no session or
synchronizer accompanies it. Select `HTTPMFA.PhonePasswordTOTPVerify` to
complete it with TOTP through `POST /v1/mfa/totp-verify` and singleton
`X-MFA-Variant: phone-password`, using the same `ActorID` as
`HTTPPhoneSignin`. The variant is never a default: an absent, unknown or other
primary's variant is refused, and another primary's challenge cannot reach the
phone owner. When `PhoneSignin.TOTP.Challenge.AllowedMethods` also lists
`"security-key"`, the existing security-key assertion routes complete the
same continuation.

## Select trusted-device issuance during password/TOTP completion

Select `PasswordSignin.TrustedDevice` alongside the existing password/TOTP
owner. Supply a deployment identifier, an independent trusted-device lookup key,
and explicit lifetime and rotation threshold (30 days and 24 hours for the
reference policy). Use the normal migration plan for the optional native device
table. If `HTTPMFA.PasswordTOTPVerify` is also selected, a first known committed
login that requests `trustDevice` returns a separate host-only cookie. Replay,
receipt recovery and uncertain outcomes do not return that credential.
Issuance alone does not enable trusted-device login, rotation, or revocation.

For the verified phone/password profile, also set
`PhoneSignin.TOTP.EnableTrustedDeviceIssuance` and use the same
`PasswordSignin.TrustedDevice` deployment policy. The phone-only TOTP graph
does not need email/password TOTP. Apply the same optional native storage
history, then call `FeatureSet.PhoneTOTP()` with `TotpVerifyRequest.TrustDevice`
set. Only the first known committed completion can return the device
credential. After recovery proves non-commit, restart phone/password sign-in
for a new continuation; the released proof cannot be reused. This opt-in adds
no HTTP route or remembered-device use.

For the selected email/password browser profile, separately configure
`PasswordSignin.TrustedDeviceUse`. Supply retained device lookup keys with
one current version and a separate, stable `IntentKey` for live command
history. Initialize the selected migration plan, then use
`FeatureSet.PasswordTrustedDeviceUse()` with the original signed password
continuation and browser custody. This is a direct Go API; it adds no
device-use HTTP route. Phone and username continue to use their existing
selected sign-in paths.

To also allow the remembered cookie through the existing email/password
signin route, construct the server with `NewServerWithPasswordTrustedDeviceSignin`
after selecting browser password signin and native device use. The browser
sends the same password request and its existing `__Host-identity_trusted_device`
cookie; no new endpoint, request field, or caller retry key is accepted. An
absent cookie leaves the normal TOTP challenge available. A rejected or
uncertain device attempt returns no session, successor, or challenge proof.
An attempted device completion reports its own command outcome, not the
password primary's separate recovery projection.

The native owner checks current authority and risk every time. A successful use
before 24 hours does not renew or rotate the device. At or after 24 hours, one
committed use can issue a successor with the original expiry. Deliver session,
CSRF and any successor only from the first known committed result. An unknown
result can be reconciled with `RecoverTrustedDeviceUse`; recovery never reveals
credentials. The resulting session keeps single-factor password assurance and
supports ordinary session reads and cookie/CSRF logout. If selected, device
self-revocation requires a new TOTP proof and the existing password-recency
window. Disabling device use does not remove installed history or disable
ordinary password/TOTP sign-in.

## Selected MFA inventory

Set `MFAEnrollmentConfiguration.Listing = true` for guarded native
`FeatureSet.MFAListing()`. It reuses this graph's actual session reader and policy
engine and the TOTP-only PostgreSQL metadata owner; graph startup/tenant/shutdown
guards remain effective. Trusted devices remain unselected by default.

Also set `MFAEnrollmentConfiguration.TrustedDeviceListing = true` to include
safe device IDs, expiry and versions in that same inventory. This bounded profile
requires the graph's actual password/TOTP trusted-device issuance and selected
`TrustedDeviceRevoke` storage, including its native active-scope index before
initialization. It preserves any selected TOTP management labels, uses one native
metadata snapshot and adds no HTTP route or device authentication. No device
credential, digest or fingerprint is disclosed.

For a graph selecting `MFAOTPEnrollment`, set its `Listing = true` to compose
the coherent native OTP/TOTP reader instead. The same public handle returns
unexpired pending, confirmed and retained revoked metadata plus unused recovery
counts. Recipient destinations and credentials are never returned. This remains
independent of OTP login, HTTP and factor mutation. If TOTP management is also
selected, its safe labels are included; unsupported factor authority fails
closed rather than returning a partial inventory. Combining both listing flags
and `TrustedDeviceListing` adds eligible native device metadata to the same
bounded snapshot, not an independent second read. The existing OTP and TOTP
enrollment and device issuance policies remain unchanged; this does not select
multi-factor enrollment, additional login methods or security-key inventory.

Set `StoreConfiguration.HTTPMFAList = &HTTPMFAListConfiguration{}` to select
`GET /v1/mfa/list` when HTTP session routes already exist. Both borrow the exact
same safe limiter, including emergency capacity. Without HTTP session routes,
provide explicit `StandaloneRate` namespace, maximum keys and bounded degraded-
event callback. Native sessions remain required, HTTP session routes do not.
Conflicting simultaneous standalone/session rate ownership is rejected. Selecting
listing does not select enrollment, login, step-up or regeneration routes.

Real selected-reference journeys cover empty→enrolled inventory, actual code
consumption count10→9, missing-cookie/target-query denial, standalone route
selection, corrupt inventory, account blocking and post-read authority loss.
These are bounded slice results, not complete MFA/platform release qualification.

**Development checkpoint:** this module currently includes the
PostgreSQL-journaled, TLS Valkey velocity store graph and optional native OTP
Send/delivery composition with opt-in single-factor OTP sign-in. An IO-free
`NewServer` now exposes exact health/readiness probes and opt-in original-flow
HTTP initiation and selected email OTP Send/signin/recovery over that same graph.
Optional `PasswordReset` composes the native public request/completion/recovery
service with graph-owned risk and encrypted delivery; `HTTPPasswordReset`
selects its two routes using the existing signed-device and primary rate owners.
To require CAPTCHA for email reset initiation, call
`ComposeStoresWithPasswordResetCaptcha` with the selected provider callback,
replay custody and encrypted evidence configuration. Apply the selected
migration catalog before enabling traffic. The native port is then available
through `features.PasswordResetWithCaptcha()`. If `HTTPPasswordReset` is
also selected, the existing HTTPS reset-request route requires `captchaToken`
in its JSON body; completion and inspection are unchanged. If signup also
requires CAPTCHA, use the same schema, replay scope and retained keys for both
so that a provider token has one durable replay authority. Each operation
still selects its own verifier callback. Prefer the existing installed
CAPTCHA schema when replacing or extending a configured signup deployment.
To negotiate the reset email language, set
`PasswordReset.Native.Request.Delivery.RequestLocales` to `true`. Provide the
ordered canonical locales in `Delivery.Locales` and an email template for every
locale under the same template ID and version. The first locale is the default;
the selected HTTP reset request matches `Accept-Language` against this list.
This does not read a recipient preference, change the acknowledgement or select
an SMS profile. Keep the same effective language order when retrying a key.
The selected PostgreSQL/TLS-Valkey integration journey proves reset delivery,
completion, predecessor-session revocation, old-password rejection and usable
replacement-password login. Full release and remaining reset failure-path
qualification are not complete.
Fresh dependency readiness is available for this selected graph; remaining
HTTP features and complete identity journeys remain unimplemented. Selected-module
migration Check/Plan/Apply and durable native command resume are available as
explicit store operations, not automatic startup behavior.

### Selected password TOTP completion

Select `PasswordSignin.MFA` for password-first challenges and
`PasswordSignin.TOTP` for native completion. `FeatureSet.PasswordTOTP()` returns
the composed completion service. Independently select
`HTTPMFA.PasswordTOTPVerify` for its HTTP route and `HTTPPasswordSignin` for
password signin. This does not select magic-link login.

Password signin delivers a pending challenge and reveal-once `X-MFA-Token`,
not a session. Complete it through `/v1/mfa/totp-verify` with
`X-MFA-Variant: password` and the original flow/device cookies. Successful
completion delivers a session cookie and CSRF token only once. Current password
and factor authority, original primary expiry and browser binding remain
mandatory; neither a challenge nor a replay grants a new session.

The selected real PostgreSQL/TLS-Valkey HTTP journey creates the account and
factor through public operations, completes password/TOTP, reads the resulting
MFA session and logs out. This is development evidence, not full platform or
release qualification.

### Selected password recovery-code completion

Select `PasswordSignin.MFA.AllowedMethods` as `[]string{"totp", "recovery-code"}`
and configure `PasswordSignin.Recovery` with `PasswordRecoveryConfiguration`.
Its retained `VerificationKeys` must match every live enrollment/recovery-set
digest key version; missing or corrupt custody denies. The graph supplies the
original password/browser/issuer owners and counted risk policy. No TOTP login
completion owner or magic-link login is required by this recovery profile.
Enrollment confirmation remains a separate explicit selection.

Apply the selected forward migrations, start the graph, and obtain
`FeatureSet.PasswordRecovery()`. Submit `mfa.RecoveryUseRequest` with the
original continuation proof, flow cookie and opaque recovery code. The native
owner shares the original attempt budget and independently compares again under
locks before atomically burning the code and creating the session. The existing
preparation contract charges abuse-rate quota before output generation; that
charge survives a final abort and is never repeated for the same command.
Factor/child/session/lifecycle changes roll back together on final failure.

Independently select `HTTPMFA.PasswordRecoveryUse` for
`POST /v1/mfa/recovery-use`. Its closed body is `commandID`, `preAuthID`,
`continuationID`, `token`, `recoveryCode` and `callbackURL`, with the original
flow/device cookies and exact Origin. Only fresh committed delivery emits
session/CSRF credentials. Retry and code-free `RecoverRecoveryUse` preserve the
outcome without credentials. This profile imposes no additional post-login
remediation (`recoveryRequired:false`); factor-sensitive changes still require
their own eligible fresh proof and cannot substitute a recovery login.

The real PostgreSQL/TLS-Valkey journey captures a public enrollment code,
completes password-first recovery, reads the session and logs out. It also
exercises wrong-code/browser denial, late lifecycle rollback, retained rate
quota, exact retry and lost-COMMIT-acknowledgement recovery. This is a local
development checkpoint, not full MFA or platform release qualification.

### Selected magic-link TOTP completion

Select primary continuation with `MagicLink.Request.MFAContinuation` and
`MagicLink.Consume.MFA`, then select native completion with `MagicLink.TOTP`.
`MagicLinkTOTPConfiguration` supplies bounded completion timing, versioned
comparison/envelope custody and durable counters in the graph's risk namespace.
Its counter policy must be the graph's exact immutable policy; its risk policy
version is independent of the authorization revision. The graph supplies the
actual original request issuer, browser keys, session profile and provider
evaluator. Apply the selected native migrations before startup; existing
histories remain unchanged, and readiness requires current MFA successors.

After graph startup, `FeatureSet.MagicLinkTOTP()` returns the public
`mfa.TOTPCompletionService`. Submit the original child proof, browser cookie,
challenge/factor IDs and opaque TOTP code to `TotpVerify`. Only a new committed
invocation returns reveal-once session/CSRF custody. Wrong codes spend the shared
budget once per command; authenticated missing/ineligible factor selections
use the same budget after a protected eligibility recheck. Retry and
`RecoverTotpVerify` preserve original outcome
without credentials. The original primary and completion policy IDs stay
distinct. Unsupported trusted-device requests deny rather than silently degrade.

The native PostgreSQL/TLS-Valkey journey exercises primary HTTP delivery,
advanced factor epochs, encrypted factor custody, foreign-browser denial,
wrong-code accounting, competing completion, replay/recovery and current MFA
session validation. Enrollment remains a pre-existing-authority fixture, not a
public enrollment claim. The graph's selected session reader and cookie signout
now retain current MFA authority, including CSRF denial, protected lifecycle
rollback and terminal recovery. Explicit `HTTPMFA.TOTPVerify` selection exposes
the concrete TOTP completion route with the same native owners. The real HTTP
journey proves credential delivery, metadata-only exact retry, session read and
logout. This is backend composition, not a UI or a complete platform release.

The selected native TOTP handle also implements
`TotpVerificationRateSource(context.Context, mfa.TotpVerifyRequest)
(identity.UserID, string, time.Duration, error)` for consumer-owned HTTP rate
composition. Use the existing challenge verification limiter: IP admission
first, then this owned source read, subject/challenge admission, and actual
`TotpVerify`. Subject and child come from verified original issuance, never
JSON-selected identity or the transport actor. The interval is the original
signed lifetime, not remaining expiry; this quota profile requires an integral
microsecond interval between one second and five minutes.

An exact authorized committed or denied retry reads original command history
before mutable continuation/factor state. Conflicting input, unavailable
history or a foreign browser returns no quota metadata. The source read performs
no factor decryption, code comparison, native debit, reservation or issuance.
It is not completion permission. Expired proofs remain denied; use the existing
proof/code-free `RecoverTotpVerify` for historical reconciliation.

Set `StoreConfiguration.HTTPMFA` to `HTTPMFAConfiguration{TOTPVerify: true, ...}`
to select `POST /v1/mfa/totp-verify`. Actor and policy revision match native
primary issuance. Select the same verification namespace/key as other flows
when sharing their IP/subject budgets. The native TOTP, original pre-auth/device
and strict rate graph are required; omitted configuration contributes no route
or OpenAPI operation. No enrollment or trusted-device route is implied.

Select native authenticated step-up with `MFAEnrollment.ActiveStepUp`; the graph
supplies the real current-session owner and factor-verification migration.
Select `StoreConfiguration.HTTPMFAActiveStepUp` separately with exact native
allowed `TrustedOrigins`, stable `VerificationNamespace` and `VerificationKey`
to expose only the `X-MFA-Variant: step-up` arm of `POST /v1/mfa/totp-verify`.
The body is `commandID`, `factorID`, `code`; the current cookie, Origin and
synchronizer are mandatory. Only fresh known commitment reveals `proofID` for
recovery regeneration. Replay/uncertainty never redeliver it. No session,
enrollment or login route is selected by this option. Both original session
observations and proof freshness remain exclusive, non-renewable deadlines.
Recovery regeneration remains separately selected through native
`MFAEnrollment.Regeneration` and `MFARecoveryRegeneration()`. Select
`HTTPMFARecoveryRegeneration` with exact native allowed `TrustedOrigins`, stable
shared `RateNamespace` and `RateKey` to expose `POST /v1/mfa/recovery-regenerate`.
The body is `commandID`, `proofID`; the original cookie, Origin and synchronizer
are required. Count and freshness come from the native replacement policy,
not the request. The graph supplies the committed-only original factor-proof
source, native whole-set replacement and atomic session revocation. Selecting
this endpoint does not implicitly select the step-up, enrollment or login routes.

Only fresh known commitment returns the complete replacement set. All subject
sessions are revoked, so sign in again using an enrolled factor or a new recovery
code. Further HTTP attempts with the revoked cookie deny without returning codes.
Ambiguous responses retain the original command/outcome without plaintext; use
the native `RecoverRecoveryRegenerate` operation under trusted caller policy to
reconcile history. Neither that recovery nor matching native retries redeliver
codes. A real PostgreSQL/TLS-Valkey journey proves HTTP step-up, lifecycle rollback,
replacement, old-code denial, new-code login/logout, competing requests and lost
commit acknowledgement. This is slice evidence, not full platform release proof.

The [external TOTP enrollment consumer](identitytest_totp_enrollment.md) uses
the optional identitytest helpers with the original session, synchronizer and
genuinely pending enrollment, without promoting that session.

Select pending enrollment separately with `StoreConfiguration.MFAEnrollment`
and `HTTPMFAEnrollment`. The latter requires the real session, password
verification and strict HTTP rate graph, an exact subset of native management
origins, and stable rate namespace/key. `RecoveryCodes` defaults to ten and is
bounded to 1..20. It selects only `POST /v1/mfa/enable`; login is not a dependency
of that HTTP selection. Submit the original session cookie, synchronizer,
Origin, verification proof ID and unchanged request key. Success creates a
pending factor, not a session or active factor. Recovery codes appear only on
the fresh known commit. Matching retries cannot retrieve them again.

Native keyed preparation conceals preliminary rejection details as unavailable;
a wrong synchronizer can therefore return 503 without creating a factor or
consuming the verification proof. Never treat that response as permission to
replace request custody or bypass CSRF. Separate URI/confirmation operations
remain required and independently selectable below. Password-first MFA login
is independently selected through `PasswordSignin.MFA` and `PasswordSignin.TOTP`.

Set `HTTPMFAEnrollment.ProvisioningURI` explicitly to also select
`POST /v1/mfa/totp-uri`. The graph supplies the actual native original-custody
quota source and shares secret-operation rate budgets. The source is read-only;
it cannot consume revelation, decrypt the factor secret or renew the retained
disclosure deadline. The real journey proves HTTP URI delivery and metadata-only
replay.

Set `HTTPMFAEnrollment.Confirmation` with stable `VerificationNamespace` and
`VerificationKey` to select authenticated activation on the shared
`POST /v1/mfa/totp-verify` route. Use the same verification identity as other
flows when sharing their quotas. JSON contains only `commandID`, `factorID` and
`code`; `X-MFA-Variant: enrollment`, the original session cookie, exact Origin
and synchronizer are mandatory. Missing/unselected variants never fall back to
login. Native source reads do not compare codes or activate; protected execution
owns both. Activation/retry returns historical metadata, no session or URI.
The real HTTP enrollment journey includes confirmation and retains the original
SFA session unchanged. Password-first MFA login is independently selected as
described above; activation does not promote the original SFA session.

Reset currently requires the selected OTP/delivery graph and uses one of its
configured session schemas. Supply `PasswordResetConfiguration.Native` with
the native password profile, HIBP/password policy, issuer custody, current
authorization and explicit bounded callbacks; leave its risk evaluation and
request delivery owner/renderer unset so composition supplies the existing
owners. After explicit initialization, `features.PasswordReset()` returns the
public workflow port. Calls before initialization, after closure or outside
configured tenants deny. HTTP remains independently opt-in and requires the
existing `HTTPPreAuth.Device` and `HTTPRate` selections. Disabled reset HTTP
exports neither routes nor operation metadata.

The native reset integration uses the owned observed HIBP checker and signal
provider with the native PostgreSQL audit adapter,
with only fixed-endpoint HTTPS response IO substituted by synthetic fixtures.
It proves prefix-only padded requests and denial before protected effects for
breaches, malformed responses, outages and redirects; a zero-count padding row
permits the clean replacement. Replay performs no additional provider request.
Select `Native.CollectReset` with `Native.Screening.Collect` nil for attributed
screening. Its original binding and authenticated issuer challenge supply audit
identity without transport reconstruction or a fabricated attempt. Required
query/match/rejection records are checked in native storage. Synthetic lost
acknowledgement denies even a clean candidate; unchanged records reconcile
idempotently without screening again. This is consumer integration evidence,
not live provider interoperability, real audit transport-disconnect qualification
or a durable audit-outage backlog. A host selecting a different failure policy
must retain original records through the existing audit protocol, not invent a
second identity journal or silently accept undelivered required events.

`PasswordSignin` independently selects the native password login/recovery port,
available as `features.PasswordSignin()`. Supply `PasswordSigninConfiguration.Native`
with the native verifier, signing/flow/session keys and exact password original-
flow profile; leave `Native.Risk.Evaluation` zero for graph-owned counted risk.
Query/admission policy and revision must match this graph's authorization owner.
The current composition requires OTP's selected consuming session storage base,
but does not authenticate using OTP or accept its different original-flow action.
Startup, tenant and shutdown guards apply equally to login and recovery. No
password signin route is implicitly enabled. Native password material has one
independent migration history shared with reset; selected signin additionally
installs the native session-issuance purpose extension without rewriting either
workflow's existing history. The native integration journey authenticates an
existing session before reset and denies that same bearer afterward, then proves
replacement-password login through real selected HTTP initiation and signin.
The preexisting account/factor fixture remains explicit; this does not prove
registration or full release qualification.

Select `PasswordSignin.PreAuth` to compose the native original password-flow
issuer, using an exact retained `Native.FlowKeys` index and the signin owner's
action, policy and revision. Its public port is `features.PasswordPreAuth()`;
it does not change OTP initiation or implicitly select HTTP. Select
`HTTPPasswordSignin` separately, with the matching service actor/revision and
the shared `HTTPPreAuth.Device`/`HTTPRate` selections. POST
`/v1/session/preauth-issue` with `{"method":"password"}` to receive an original
flow and secure cookie, then POST `/v1/password/signin` with `flowID`,
`identifier`, `password` and the exact `callbackURL`, carrying the original
flow and device cookies. Optional `remember` must match initiation. Omitted
method retains OTP; an OTP original flow cannot authenticate password login.
Both profiles share original-flow rate admission and secure cookie policy.
Successful signin delivers the session cookie and `X-CSRF-Token`, never JSON
credentials. Replay cannot reveal either again. Reset and signin coexist as
one canonical password-owner contribution. Disabled password HTTP exports
neither signin nor the password method in initiation metadata. The current
reference profile still requires OTP's storage/device graph; independent
password-only composition remains an end-state obligation.

`PasswordSignup` independently selects required-email-verification registration
and its native confirmation/recovery owner. Configure immutable native field,
address, registration, password/HIBP and authorization policies, then supply the
paired issuer/preparation configuration and protected counter configuration.
Leave native evaluator, issuer/codec/counters and delivery owner/renderer absent:
the graph constructs these actual owners together. `Native.AuthorizationNamespace`
must match OTP's consuming user-policy namespace; the new account acquires its
epoch in the registration transaction. Missing or mismatched selection fails
construction rather than creating an account that cannot log in. The graph
exports `features.PasswordSignup()` and `features.RegistrationVerification()`
only after explicit selection, with initialization, tenant and shutdown guards.

`Session` independently selects primary session reads, self-signout and command
recovery through `features.Sessions()`. Supply its native authority profile,
repository, explicit clock/policy/transaction bounds and retained lookup keys.
`Native.Validation.Clock` must be absent: the graph uses `Native.Execution.Clock`
for reads and protected revocation. The explicit verified profile, selected OTP
signin and optional magic-link consumption share one kind-dispatched primary
reader and the same transactional logout selection, without fallback. Every
selected consuming issuer must match deployment, policy namespace, audience,
repository and cookie deletion tuple. Retained lookup keys must contain each
issuer's exact current version and material; historical rotation keys may remain.
Nonempty `CSRFKeys` selects strict cookie logout and must include each selected
consuming issuer's exact current CSRF key;
an empty slice disables cookie logout rather than enabling a legacy bypass.
Request-only magic-link selection grants no session authority. This composition
does not enable anonymous or organization session authority. MFA requires its
explicit consuming issuer selection. `Session.Passkey` additionally opts the
configured native passkey issuer into the same common read/logout owner,
including independently selected HTTP session routes; it defaults to false.

`HTTPSession.SelfDeviceInventory` opts an ordinary cookie profile into
`GET /v1/session/list?limit=1`. The primary authenticates the original cookie
and evaluates `identity.session.list` against the current user's own
`identity.user` resource. Pages contain only display metadata. Follow
`nextCursor` when present, preserving `includeInactive` across the traversal;
an empty page may still have a continuation. The route does not update
activity, issue cookies, or select an account slot. It cannot coexist with
`HTTPSession.AccountSessions`. Set `Session.DeviceHistory` before migrating
and retain that selection after disabling the HTTP route. It reuses the same
installed device history as the administrative session-list profile.

Set `Session.RevokeSetHistory` and apply the native session migration before
enabling `HTTPSession.SelfRevokeSet`. Choose `RevokeOther`, `RevokeAll`, or
both, and set `MaximumSessions` to the all-or-nothing transaction bound. Keep
the history selected if the HTTP routes are later disabled. These routes use
the ordinary password cookie, the original stored synchronizer, exact trusted
origin, and shared atomic HTTP admission. They do not consume cached authority
or switch to a retained account cookie.

Revoke-other keeps the original session. Revoke-all additionally requires the
current subject version and an explicit choice of whether to revoke the source.
Only an explicit, committed include-current operation clears the current cookie
tuple. Preserve the original recovery identity if the response is ambiguous.

`HTTPSession.CompanionCache` opts ordinary password-cookie sessions into a
bounded encrypted companion on `GET /v1/session/get`. Set the native `Codec`,
distinct host-only `Cookie` policy with the same `SameSite` as the original,
and `MaximumCookieBytes` (512–3800). The codec uses the existing
`ReferenceDependencies.EnvelopeKeys` and the existing primary service. A
missing or invalid companion falls back to primary; the companion alone
cannot authenticate. An authenticated GET may set only the companion without
changing the original cookie or its authoritative deadline. Use the original
cookie and stored synchronizer to sign out; successful native signout then
clears the original and companion scopes. Omit the option for the original
behavior. Do not combine this profile with Valkey reads, refresh, account
selection, transfer, enrichment, or the guest read profile. No migrations
or separate runtime services are required.

`HTTPSession.LabelUpdate` independently opts the ordinary password-cookie
profile into `POST /v1/session/update`. Retain `Session.DeviceHistory` and
configure the existing durable request-key namespace and one of the retained
`Session.CSRFKeys` as the issue key. Supply the original cookie, exact HTTPS
Origin, current `X-CSRF-Token` and one `Idempotency-Key` of 16–128 ASCII token
bytes. Send `sessionID`, the current numeric `expectedVersion`, and optional
`deviceLabel` (omission or empty clears it). A fresh success supplies a new
`X-CSRF-Token` and `X-Session-Version` without changing the original cookie.
Use the new proof for subsequent writes and signout. Retry the original body
and key with the current proof to recover only the original command outcome.
A lost replacement proof is not retrievable from history; reauthenticate
normally before starting new work. This does not select account-slot writes.

`HTTPSession.Transfer` opts the verified password-browser graph into transfer
between two distinct HTTPS hostnames mapped to the same tenant. The original
password/pre-auth origin is the source. Configure the target origin, target
flow-cookie key and retained keys, capability issuer for the **session**
audience, and original preparation/output encryption custody. The transfer
issuer is not the registration email issuer. Use the existing Reference
migration runner before enabling traffic. `Session.TransferIssuancePredecessor`
must match the selected installed purpose constraint. Retain this history
selection after installation, including when `HTTPSession.Transfer` is disabled.

1. On the target, `POST /v1/session/preauth-issue` with
   `{"method":"transfer-target"}`. Retain the target host's flow cookie and
   the returned flow ID. It issues no session or device cookie.
2. On the source, `POST /v1/session/transfer-generate` with `{"flowID":"…"}`,
   the source session cookie, exact Origin, `X-CSRF-Token` and one
   `Idempotency-Key`. Carry the returned proof privately to the target, not in
   a URL or log.
3. On the target, `POST /v1/session/transfer-consume` with the flow ID and proof,
   the original target flow cookie, exact Origin and a separate retry key for
   this command. Only the first acknowledged commit returns a bearer in JSON.
4. Present that bearer to the target's `GET /v1/session/get`. The child keeps
   the source lifetime and has no refresh, cookie or ordinary/cache fallback.
   The existing source cookie remains unchanged.

For retry, send the same original input and key while the original credentials
are verifiable. A known replay returns only command metadata. A lost response
does not authorize redelivery. Disabling `HTTPSession.Transfer` removes both
transfer routes, their OpenAPI operations and the target-only GET profile without
rolling back the retained schema or breaking the ordinary session routes.

`MagicLink` selects native request and optional explicit consumption. Supply
versioned issuer/custody keys, address normalization, exact trusted origins and
callbacks, original browser-flow keys, delivery template/endpoint and bounded
policy configuration. Leave request risk evaluation and delivery owner/renderer
unset: the graph injects its counted risk evaluator and encrypted delivery owner.
`PreAuth` selects original flow issuance; `HTTPMagicLink` independently opts into
request/consume routes and requires the shared HTTP rate/device graph. The
named `magic-link` method on `/v1/session/preauth-issue` creates original intent.
Email delivery carries the bearer in a URL fragment; the landing page belongs
to the consumer, not this backend. Only explicit POST consumption can log in.

The current reference journey uses a publicly registered, verified account
without enrolled MFA. It proves request, encrypted delivery, scanner/foreign-
browser denial, one-use login, session read and transactional cookie logout,
including rollback/recovery. Retry cannot disclose credentials again. Resend,
supersession and optional signup/MFA continuation are still under development;
do not treat this existing-account journey as complete magic-link parity.

Native TOTP completion is being composed with protected provider custody and
the real command-owned counter adapter, not Authentication-lane admission or a
fabricated session. Submitted code/browser intent remains the journal identity;
counter preparation is separate. Provider facts enter the existing encrypted
session preparation output and retain original expiry on restore. This path is
not selected by the graph or HTTP yet: primary MFA challenge branching and a
positive public-path PostgreSQL journey remain required before enablement.

`PasswordVerification` selects native reauthentication through
`features.PasswordVerification()` and, when retained `CSRFKeys` are supplied,
`features.CookiePasswordVerification()`. It requires selected password signin
and primary sessions with matching authority, repository and current issuer
keys. Leave native risk evaluation and verifier clock absent: the graph supplies
its counted risk owner and the selected session authority clock. Configure exact
purpose/action/audience targets and native signing-key retention explicitly.
Verification issues only the native bounded proof; it does not extend sessions
or consume that proof. Historical recovery does not redeliver it.

`PasswordChange` selects the native keyed replacement and recovery ports through
`features.PasswordChange()` and, with verification's retained CSRF keys,
`features.CookiePasswordChange()`. Supply native screening/session-disposition
policy, the kernel-constructed keyed profile and protected counter configuration
in the graph's risk namespace; leave `Native.Counters` and screening clock absent.
The graph requires the native local envelope keyring and constructs the existing
protected owner, never an unkeyed fallback. Native defaults revoke all sessions;
preservation requires explicit policy. Original proof consumption, credential
replacement and session effects stay in the sole native transaction. Existing
reset and signin migrations remain unchanged; change adds native counter
preparation and session-effect/continuation suffixes. Provider screening defers
only command-owned velocity to those mandatory protected counters. These native
selections do not implicitly expose routes.

Select `HTTPPasswordVerification` and `HTTPPasswordChange` independently to
expose POST `/v1/password/verify` and `/v1/password/change`. Each uses an explicit
cookie or bearer transport, stable rate namespace and dedicated rate key.
Cookie selection requires exact HTTPS trusted origins and native CSRF custody;
bearer selection forbids origins and never borrows cookies. Verification also
requires the selected original browser-device owner. Verification returns a
bounded original proof; change accepts its `proofID`, `newPassword` and required
`Idempotency-Key`. Neither route returns password hashes or replacement session
credentials. Required graph authority and shutdown/drain guards cover primary
readers as well as the protected mutation. Revocation denies HTTP retries using
the old session; authorized native recovery can disclose the original outcome
without reauthenticating that session or redelivering credentials.

The real PostgreSQL/TLS-Valkey reference journey exercises registration,
delivered email proof, confirmation, login, reauthentication, protected change,
downstream rollback, original-session revocation and old/new-password login.
Provider network responses remain controlled fixtures; release qualification
and the remaining identity-platform workflows are outstanding.

Select `HTTPSession` separately to expose GET `/v1/session/get` and POST
`/v1/session/signout`. Configure one explicit cookie or bearer transport; cookie
mode requires exact HTTPS trusted origins, while bearer mode forbids them and
never uses ambient cookies. Supply a deployment-scoped rate namespace, bounded
emergency capacity and a synchronous bounded degradation recorder. Both routes
share one native safe-rate budget. Cookie logout sends strict JSON `{}` and the
signin-delivered `X-CSRF-Token` under the trusted Origin. Only confirmed success
clears transport; failed or ambiguous mutation does not retry automatically.
An inactive/absent session yields neutral logout. Selected session routes and
original-flow initiation form one contribution, preserving device custody and
named signup/password methods. Disabled session HTTP contributes no read/logout
routes or metadata. Native and HTTP work deny after graph closure; in-flight
native HTTP calls join cancellation and drain.

Select `PasswordSignup.PreAuth`, `HTTPPasswordSignup`, shared `HTTPPreAuth` and
`HTTPRate` to expose signup initiation. POST `/v1/session/preauth-issue` with
`{"method":"signup"}`, then `/v1/password/signup` with `flowID`, `email`,
`password` and the original exact `callbackURL`, carrying the returned cookies
and an `Idempotency-Key`. Signup returns a neutral verification acknowledgement,
not an account ID or session. The configured worker sends the encrypted native
verification delivery. Identical keyed retry retains original effects; changing
the original input conflicts. Occupied-address acknowledgement does not replace
credentials, issue another grant or reset authorization authority.

Select `HTTPRegistrationVerification` separately for
`/v1/email/verification-confirm`. Supply the delivered `token`, original exact
`callback` and a stable canonical `commandID` under the configured HTTPS Origin.
Confirmation atomically verifies the original address and consumes its proof;
it issues no session. Exact replay returns metadata, not the address again.
Failed protected attempts remain charged, while domain changes roll back; proven
abort terminally retires the grant rather than resetting it for reuse. Typed
recovery is available through the public native ports; no HTTP recovery route
is implicitly added. After confirmation, use the independently selected password
initiation/signin route described above.

Apply selected-owner migrations for registration, verification and protected
counter extensions alongside the shared kernel, password, factor, capability,
delivery and authorization histories. Existing history bytes remain unchanged.
The native integration journey creates accounts and original flows through
public HTTP and actual migrations, then proves captured delivery, confirmation,
login, denial and rollback. Historical velocity warmup remains an explicit test
fixture, not proof of fresh velocity bootstrap or full release qualification.

Use selected-owner Check/Plan/Apply for reset installation, rather than only
the legacy shared `MigrationSource()`. Independent native histories install
kernel replacement/reset effects, password material, factor authority,
capability provenance and session reset effects without changing the installed
shared prefix. HTTP completion additionally selects native atomic rate receipts.
Pending kernel prerequisites must be explicitly selected; installed compatible
prerequisites are reused. Existing accounts are not implicitly assigned empty
factor authority: unreconciled authority continues to fail closed.

## Optional Valkey velocity composition

Supply a caller-owned `go-postgres` pool and one
`VelocityStoreConfiguration`, then construct the sealed graph:

```go
func compose(pool *postgres.Pool, velocity reference.VelocityStoreConfiguration) (reference.StoreSet, error) {
    return reference.ComposeStores(
        reference.StoreConfiguration{Velocity: velocity},
        reference.ReferenceDependencies{PostgreSQL: pool},
    )
}
```

The named modules are `github.com/faustbrian/go-postgres` and
`github.com/faustbrian/go-identity/reference`. Configuration selects the schema,
unique tenant allowlist, positive primary/recovery timeouts, a lease at most one
minute, batch (1–1000; reference 100) and maximum records (1–100000). Recovery
timeout must be less than the lease. `Native` selects the deployment namespace,
stable replay secret, risk policy, complete retained digest-key history,
canonical `rediss://DNS:port` endpoint, TLS name/preferences, explicit PEM trust,
opaque copied credential, bounded native timeout/pool and the native topology:
`standalone`, `replicated-primary`, `cluster-single-shard`, `cluster` or
`cluster-replicated`. The two routed cluster profiles also need
`Native.ClusterHosts`, the hostnames every primary and replica announces.
The primary receives those exact namespace/secret/policy/key values internally.
To rotate digest keys, put the new version first and keep every old version
configured until its history has left journal replay: recovery that replays
history naming a removed version fails with `risk.ErrInvalidCounterCommand`.
Replay needs at least one hour of journal coverage, but when old history stops
being replayed is not proven, so do not retire an old key yet.
The non-standalone topology tests need separate fixture leases: run
`TestReferenceVelocityReplicatedPrimaryTopology` under
`testenv -services=valkey-tls`, `TestReferenceVelocityClusterSingleShardTopology`
under `testenv -services=valkey-tls-cluster`, and
`TestReferenceVelocityClusterTopology` and
`TestReferenceVelocityClusterReplicatedTopology` under
`testenv -services=valkey-tls-cluster3,valkey-tls-cluster3-replicas`. CI runs
the last three in the `reference-topology` job.

Construction performs no network IO or migration. Explicitly install the
returned `MigrationSource()` using the existing `go-migrations/v3` PostgreSQL
backend and runner before recovery. Then install the returned
`RiskClockLeadMigrationSource()` with a second runner on the same backend's
`ForNamespace(RiskClockLeadMigrationNamespace)`; its clock-lead swaps use the
permanent allocation 2001–2009 in that ledger. No private SQL runner or copied migration
history is provided. Kernel versions remain 1–9; reference velocity uses the
permanent allocation 1000–1011. Do not silently adopt a differently allocated
existing ledger. Prefer the explicit Check/Plan/Apply operations below for
complete selected-owner migration coordination.

Call `stores.RecoverVelocity(ctx, tenant)` explicitly. It returns no counter
store until the actual primary journal has a full hour of coverage, all original
terminal records are restored and acknowledged, and the exact native publication
is confirmed and activated by the primary. A fresh empty journal is **not**
healthy. After genuine warmup, another explicit recovery can establish the
covered cut. There is no automatic polling, health renewal or hidden retry.

Use the returned `risk.CounterStore` with `risk.NewCounterCoordinator`; the
owned store records durable intent before its single native mutation and
retains the original outcome through that exact primary receipt. Retain a known
committed result even if a later error denies positive admission. Pending or
unknown outcomes never permit redispatch.

Call `stores.Close(ctx)` to cancel and join recovery and close owned native
connections. Close the caller-owned primary pool separately, after its users
have finished. No handler, health/readiness endpoint or background worker is
created by this development slice.

Successful recovery also retains that exact counter owner for the forthcoming
feature-composition path. Its internal deferred connection rejects requests
before recovery, during a new recovery generation and after shutdown. A failed
new generation cannot fall back to the previous activation. Routing adds no
retry or renewal and preserves the native owner's original outcome declaration.
The optional OTP profile uses this connection internally; it does not accept a
caller-written risk evaluator or counter store.

## Optional OTP Send composition

### Optional HTTP rate storage

`StoreConfiguration.HTTPRate` selects one native strict PostgreSQL backend and
the HTTP owner's fixed authentication/delivery policies. Supply a namespace,
nonzero 32-byte identifier key and explicit duration bounds: each of maximum
duration, timeout, lock timeout and rollback timeout is 1ms–2s; timeout must not
exceed maximum duration, and lock/rollback must not exceed timeout. Configure
the caller pool with `search_path=public`: the native adapter owns unqualified
SQL and cannot safely share an ambiguous search path. Callbacks that change
connection search paths violate this deployment requirement.

Construction freezes configuration without database IO or schema installation.
Check/Plan/Apply includes the native version-one migration in the independent
`identity_http_rate` history; `MigrationSource()`'s existing shared prefix is
unchanged. Nil selects neither the backend nor its migration. Graph shutdown
permanently denies later admission but leaves the caller pool owned by the
caller. This prerequisite does not by itself prove HTTP readiness or a complete
browser-login journey.

### Selected server construction

After `ComposeStores`, `ComposeProviders`, `ComposeWorkers` and
`ComposeFeatures`, call `NewServer(config, dependencies, features)` with the
same caller-owned PostgreSQL pool. Construction performs no IO, callbacks,
migrations, startup or goroutine creation. Supply the exact complete upstream
`identity.PolicySet`: authorization must be the same comparable service handle
bound into the graph, and all four identity callbacks are required. No member
is replaced or defaulted. For noncomparable service implementations, supply a
pointer handle consistently to both configuration stages.

The current profile accepts only `PostgresWithValkey`, explicit transport
limits/hosts, a non-nil bounded tenant resolver, and disabled bootstrap and
startup migration application. Migration lock timeout is 1ms–5m and command
retention 1h–87600h; worker concurrency is 1–1024, lease/drain bounds 1s–1h.
Enabled provider entries are rejected until their native selection is composed,
rather than silently omitted. The required PostgreSQL-only deployment profile
and complete worker/server lifecycle remain future implementation work.

`StoreConfiguration.HTTPPreAuth` opts into `/v1/session/preauth-issue` and its
OpenAPI operation. It requires selected OTP original-flow issuance and
`HTTPRate`; nil contributes neither route nor metadata. Supply the shared
eventual-session lifetime policy; optional browser-device configuration selects
the existing non-authenticating correlation codec. Native issuer configuration
owns origin, cookie, callback, action and policy. No application handler, rate
backend or domain-store override is accepted.
Selected HTTP initiation requires the canonical five-minute `OTP.PreAuth.FlowTTL`;
other lifetimes are rejected during composition, before rate admission or native
preparation. Direct native issuance retains its existing 1–10-minute profile.

`StoreConfiguration.HTTPEmailSignin` selects `/v1/otp/send`, `/v1/otp/signin`
and `/v1/otp/signin/recover` with their native OpenAPI operations. Nil exposes
none of these routes or metadata. Selection requires `OTP.Signin`,
`HTTPPreAuth` with its dedicated browser-device profile, and `HTTPRate`.
Supply email-owned address normalization plus trusted actor, policy revision
and target. Send and signin query policies must share the same authorization
handle and revision; the native issuer owns session cookie and audience.
Network JSON limits must admit at least 44 fields, including digest array
elements in the recovery envelope, and nesting depth at least 3; smaller limits
fail construction. Use explicit bounded body and decoded sizes.
No application handlers, stores or workflow callbacks supply these operations.
Recovery returns the historical committed outcome, never another session
cookie or CSRF credential. The selected HTTPS integration exercises initiation,
Send/replay, native delivery, consuming signin and recovery against PostgreSQL
and TLS Valkey; it is not full-platform or positive-readiness evidence.

The tenant resolver runs synchronously with a bounded request context after
trusted network resolution and before a workflow. Its nonempty result must
equal the tenant bound to the exact configured host; errors, panics,
cancellation, missing tenants and conflicts deny without credentials or raw
callback errors. Resolvers must honor cancellation and be concurrency-safe.
The router freezes host policy and OpenAPI metadata at construction.

`Handler()` returns the owned standard-library handler. `OpenAPI()` exposes
detached native document snapshots. Only `GET /healthz` and `GET /readyz` are
probes; no `/v1` aliases exist. Health is process liveness, not store readiness.
Readiness denies before initialization, during recovery and after closure. Each
bounded observation checks every selected native migration owner and the current
original PostgreSQL journal/TLS Valkey custody for every configured tenant.
Missing or incompatible schema, unavailable stores and expired ownership deny.
Probes do not debit counters, repair state, renew leases or refresh evidence.
A successful probe is a momentary observation of this selected graph, not
permission to bypass credential checks or proof of full-platform readiness.
Healthy velocity recovery requires historical coverage of the maximum configured
window; a fresh journal cannot skip that warmup. Recovery remains explicit when
original ownership expires. Readiness does not run it automatically.
Initialize features and deploy migrations explicitly; graph closure prevents
later workflow admission without taking ownership of the caller pool.
This constructor is not a completed login/reference-server milestone.

### OTP and delivery selection

Select both `StoreConfiguration.OTP` and `StoreConfiguration.Delivery`, with
deployment envelope keys and a bounded sender in `ReferenceDependencies`.
The delivery profile must enable state tracking and use production policies.
Risk uses the velocity graph's exact policy and retained keys. This checkpoint
supports velocity-only admission: required unsupported signals fail composition
rather than receiving permissive stand-ins.

Compose in order with `ComposeProviders(stores)`,
`ComposeWorkers(stores, providers, workerConfigs...)`, then
`ComposeFeatures(stores, providers, workers)`. These stages perform no network
IO and start no goroutines. Every selected tenant needs a real delivery worker
for the selected OTP provider version. All handles share the store lifetime;
foreign, reused or incomplete graphs are rejected.
All workers share the strictest retained sender-concurrency ceiling before
claiming. Dedicate the sender instance to this graph; unrelated graphs or direct
callers require their own shared capacity control.

Select `OTP.Signin` with the native `otp/postgres.SigninConfig` to enable
`features.OTPSignin()`. Nil leaves the handle unavailable and contributes no
consuming migrations. Sign-in uses the existing Send owner, selected tenant
allowlist and store lifetime; it is unavailable before `features.Initialize`
and after store shutdown. No route, worker or listener is started implicitly.
The sign-in profile must use the same global authority and user policy namespace
as Send and requires its pre-auth session configuration. Its bounded policy
must authoritatively deny single-factor issuance when MFA is required; this
profile does not implement MFA continuation.

Use the public `otp.SigninService` with original Send possession and challenge
code. Successful new commitment returns the session credential and CSRF token
once. Preserve its recovery handle for `RecoverSignin`, including ambiguous
outcomes; recovery returns original history without redelivering credentials.
The native adapter owns atomic challenge/pre-auth consumption, session issuance,
audit and lifecycle effects. Consumers supply configuration and bounded policy,
not domain workflow callbacks or stores.

Selected OTP signin also exposes `features.OTPSigninSource()` for code-free
original identifier discovery through that same native owner. Supply original
Send/pre-auth possession and trusted caller; current primary policy and recipient
are checked without an attempt debit or session effect. Use the sensitive
projection only for trusted transport rate admission, never client output or
login authority. Startup, tenant and shutdown guards apply to retained readers.

Select `OTP.PreAuth` to obtain `features.PreAuth()` for original flow initiation.
Its fixed deployment origin/callback/service actor and retained cookie key
version are explicit configuration; action, policy and native namespace are
derived from the same OTP owner. Resolve the shared `session.RememberPolicy`
before `Prepare(ctx, input)`, retain the preparation's unchanged `Command`, then
call `Issue`. Only a fresh successful commitment delivers a reveal-once token
and credential-free secure cookie metadata. Recovery returns historical outcome,
never another token or renewed lifetime. The graph must be initialized; unknown
tenants and closed graphs deny. No SQL, workflow callback or HTTP route is
consumer-owned. Nil leaves initiation absent. Compose transport separately.

The integration suite composes this selected handle with the public
`http/session.NewPreAuthFeature` and `http.NewRouter` over real HTTPS. It checks
original committed PostgreSQL flow identity/timestamps, secure cookie custody,
startup/shutdown denial, and independently constructed HTTP owners sharing a
strict PostgreSQL IP budget. Its rate-schema installation and owner selector
are test fixtures, not a production reference constructor or migration
contributor. Final `NewServer` composition and the complete OTP browser login
journey remain pending.

Initiation adds the owner-produced version 1420 to the permanently named native
`identity_preauth` ledger, not the shared `MigrationSource`. Install through
the existing reference Check/Plan/Apply APIs selecting `identity/session/postgres`
after its shared prerequisites. The existing native global command/lock owner
coordinates both histories. This permits later sign-in selection without an
earlier pending gap. Module numeric versions summarize maxima; only compatible
status proves every participating history is complete. Plan step `FromVersion`
belongs to its `SourceDigest` history. Existing deployment histories are unchanged.

`StoreSet.MigrationSource()` preserves kernel 1–9 and risk 1000–1011 exactly.
Selecting OTP/delivery appends owner-produced kernel 1012–1018, OTP 1100–1103,
pre-auth session 1200–1201, distinct authenticated session 1210, delivery
1250–1254 and authorization authority 1300. Selected delivery cancellation uses
1255, receipt metadata uses 1256, authenticated receipt commands use 1257, and
reconciliation uses 1258–1260. Receipt metadata is included whenever receipt
tracking, authenticated receipts or reconciliation needs it; unselected
extensions remain absent. Consuming sign-in appends OTP 1400 and session
1411–1416, with 1410 only for a distinct sign-in session schema. Existing Send-only histories
remain unchanged. Shared session schemas reuse one base; OTP, session
and risk owners must otherwise use distinct schemas. Unselected profiles
contribute no schema. These are
new permanent reference allocations, not changes to applied history. Keep the
selected schemas, global authority and `OTP.BootstrapTenantIDs` unchanged after
apply; later tenant onboarding uses owned lifecycle APIs. Bootstrap tenants are
copied explicitly and are not inferred from velocity scopes. An empty set grants
no bootstrap tenant authority.

`stores.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules:
[]ModuleID{"identity/postgres", "identity/risk/postgres"}})` performs bounded
read-only discovery. It never prepares a ledger or acquires apply ownership.
Statuses contain current/required versions and compatible, required, dirty or
incompatible state. Only selected canonical IDs are accepted; caller current
versions are forbidden. Each requested owner's complete physical history is
validated. Missing records with owned objects, including empty schemas, are
unmanaged/incompatible rather than permission to baseline them.

Selected OTP/delivery also includes `identity/otp/postgres`,
`identity/session/postgres`, `identity/delivery/postgres`,
`authorization/postgres`, `audit/postgres`, `outbox/postgres` and
`outbox/postgres/identity`. The last three retain their original independent
histories in native namespaces `audit`, `outbox` and `identity_outbox`
(`public.golib_migrations_<namespace>`). Audit fresh-role preflight must share
its history's native `InstallFresh` transaction; existing role collisions are
not ownership proof or permission for adoption.

`stores.ReferenceMigrationPlan(ctx, ReferenceMigrationPlanRequest{Modules:
[]ModuleID{"identity/postgres", "identity/risk/postgres"}})` returns a detached
canonical plan without writes or apply locks. Modules contain sorted current
versions; steps retain native order and owner-local previous versions. A valid
zero-step plan has a nonzero digest; any error returns no usable plan. Pending
prerequisites must be explicitly selected, while completed prerequisites need
not be selected. In particular, the interleaved shared kernel/risk history
cannot be reordered or filtered into an invalid suffix. Lifecycle outbox
planning also discovers the root outbox prerequisite and rejects an unselected
pending root. Independent histories follow shared, audit, outbox, lifecycle
order; later unselected shared owners are not implicitly appended.

Plans bind whole participating native sources, ownership guards, audit fresh
preflight and persisted ledger metadata. V1 uses domain-separated SHA-256 with
big-endian uint64 numbers/counts, length-prefixed strings and fixed 32-byte
digests. No SQL, process identity or observation time is exposed. Returned
collections belong to the caller; mutation invalidates the digest and never
changes future results. Different ledgers are separately discovered snapshots,
not a global atomic snapshot. Apply rediscovers under ownership and
validate the complete value before writing, including no-op plans.

### Velocity journal retention: an operator schedule

Reference runs no background loop for the velocity journal prune. Apply
`StoreSet.VelocityPruneMigrationSource()` with the native runner in
`VelocityPruneMigrationNamespace`; its first step adds the sealed
`pruned_through` watermark and its second the `velocity_retirements` audit.
Then the deployment's scheduler must call
`FeatureSet.VelocityRetention()` and `Prune(ctx, tenant, limit)` for every
velocity tenant, with a limit of 1–1024, repeating while `Remaining` is true,
on a schedule shorter than the maximum velocity window.

The schedule is what bounds an unresolved attempt. After the native store's
activation expires, recovery for a tenant fails closed while the journal
holds a pending or unknown attempt that no current activation can prove.
Only the prune retires such an attempt, once it was recorded at least
`riskpg.VelocityPruneAge` ago (the one-hour maximum window, the one-hour
Valkey replay horizon and the maximum stamp lead, about two hours). Each
retirement writes a `velocity_retirements` row naming the tenant, sequence,
operation, phase, outcome and times, without the attempt digest or keys.
Without the schedule, a tenant with an unresolved attempt stays blocked.
A pending SSO discovery attempt left when SSO discovery is turned off is
one such attempt: no command can be rebuilt for it, so only the prune
resolves it, and that tenant's recovery stalls for up to about two hours.
Readiness reports `velocity_prune_watermark_missing` before the history is
applied. Apply the second step immediately before switching traffic to the
new code. With only the first step, a prune batch holding an aged unresolved
attempt fails rather than retire it unrecorded, and so does the
identity/risk anonymization wait for that tenant, so new instances deny
readiness with `schema_incompatible` until the step exists. Applied earlier,
while older code still runs, the table fails that code's closed risk schema
vetting, so global compromise and global logout cascades reconcile as
pending until the new code runs, and attempts the older prune retires in
that gap are not audited.

Audit rows are never pruned. Each holds no user identifier, attempt digest,
fingerprint or key, and the table grows by one row per retired attempt.

### Explicit operator Apply and recovery

Set `StoreConfiguration.Migrations` to a `MigrationApplyPolicy` containing
trusted deployment `TenantID`/`ActorID`, a stable nonzero 32-byte `LookupKey`,
and a positive `CleanupTimeout` at most one minute. `LockTimeout` defaults to
30 seconds, with explicit values from one second to five minutes. The velocity
profile's `PrimaryTimeout` also bounds the entire operation, including lock
acquisition; a longer lock budget cannot extend that outer deadline. Nil policy
keeps Apply disabled without affecting read-only Check/Plan. Do not expose the
operator policy or operation as an unauthenticated HTTP endpoint.

Supply the complete unchanged plan, globally unique command ID (16–128 ASCII
letters/digits/underscore/hyphen) and an owned `identity.IdempotencyKey`:

```go
result, err := stores.ReferenceMigrationApply(ctx,
    reference.ReferenceMigrationApplyRequest{
        CommandID: commandID, Plan: planned.Plan, IdempotencyKey: retryKey,
    })
```

One native advisory ownership interval and physical connection cover every
participating namespace. Before any command, ledger or schema write, Apply
checks all participating native histories, unowned-object guards and the exact
rebuilt plan, including self-consistent but truncated/reordered submissions.
Each native batch commits SQL, its original ledger rows and command attribution
together. Fresh audit preflight and its whole history share one transaction.
No migration SQL is copied or executed by a reference-owned runner.

The Reference command requires capability history through version 007. The
optional concurrent index at capability version 008 is required for native
privacy-download supersession, not registration or OAuth device bootstrap.
Install it through the capability migration source and native PostgreSQL
runner in the same `identity_capability` namespace, only after the Reference
command is acknowledged. Reference validates an installed version 008 against
the original checksum and rejects any dirty history. Native installation does
not create Reference command receipts or settle an unfinished command.

Inspect `result.Result.State()` and the safe typed `MigrationError`; dirty,
incompatible, locked, pending and unknown are not success. Only `MigrationApplied`
proves complete current command attribution. `Receipts()` returns a detached
sorted contributor prefix; a no-op has no applied-step receipts. A later failure
does not erase earlier durable work, and a partial result is not a usable
readiness claim.

Persist the **original complete plan**, command ID and retry key in the operator
deployment workflow. Retry exactly those values to resume through a newly
constructed StoreSet. Native receipts—not matching schema or a clean external
suffix—are the sole progress authority. An ambiguous commit returns
`identity.UnknownCommitError` with that original command ID. An exact retry
reconciles authoritative native evidence under ownership before continuing;
an unavailable authority cannot prove success or rollback. Do not generate a
replacement command, infer completion from schema, advance the plan base or
delete unresolved command records. Records have no automatic expiration and
must be retained throughout the reconciliation window. Changing operator scope,
key or policy cannot rebind an old command. Retain the original policy during
recovery. Caller retry keys are never stored in plaintext.

Close cancels and drains active migration operations with finite independent
cleanup, without closing the borrowed PostgreSQL pool. Startup/readiness and
the complete ReferenceService/server facade remain unimplemented. These
operations alone do not make the reference profile deployable.

Once selected schemas exist, `features.Initialize(ctx)` registers native
metadata without warming risk or sending messages. Obtain the public Send
interface with `features.OTP()`. Calls before initialization, before valid risk
activation, for unselected tenants or after closure deny. Exact committed
receipts can replay through a reconstructed initialized graph without a fresh
counter debit; fresh requests still require activation. `workers.ProcessDeliveryOne`
performs one explicit bounded native step; callers supply scheduling, not a
replacement delivery workflow. Queue acceptance does not prove provider delivery.

Audit delivery fails closed. A lost decision gets one idempotent retry of its
original immutable event; durable audit-outage handoff remains unimplemented.
Authenticated-session parity, joint unknown-outcome recovery, complete operator
APIs and full reference acceptance remain outstanding.

## API reference

- `StoreConfiguration`: one immutable selected configuration input; copied at
  composition and never retained as caller-owned TLS/secret slices.
- `VelocityStoreConfiguration`: explicit transport, custody, scopes and
  traversal bounds. Zero does not select defaults.
- `ReferenceDependencies`: borrowed PostgreSQL and selected envelope/sender resources.
- `OTPSendConfiguration`, `DeliveryConfiguration`: explicit native workflow profiles.
- `ComposeStores`: the sole store construction entry point; validates without IO.
- `StoreSet`: sealed shared-lifetime result, not caller-constructible.
- `StoreSet.MigrationSource`: pure upstream-owned migration contributions.
- `StoreSet.RiskClockLeadMigrationSource`: the risk clock-lead swaps, an
  independent native history installed after `MigrationSource`.
- `RiskClockLeadMigrationNamespace`: the native ledger namespace for
  `RiskClockLeadMigrationSource`.
- `StoreSet.ReferenceMigrationCheck`: authoritative read-only selected-owner
  compatibility, bounded by the store lifetime; no partial statuses on failure.
- `StoreSet.ReferenceMigrationPlan`: deterministic read-only plan with complete
  participating source/history binding; no usable plan on failure.
- `MigrationApplyPolicy`: explicit copied operator scope, keyed retry binding
  and finite ownership/cleanup policy. Nil disables Apply.
- `StoreSet.ReferenceMigrationApply`: exact original plan execution and native
  same-command reconciliation/resume, with immutable bounded receipts.
- `StoreSet.ReferenceSchemaGenerate`: export the actual native forward SQL
  through one exact, positive target version per selected owner, with source
  and artifact digests. Omitted owners, automatic latest versions, and
  installed state are not implied. This read-only output is not an apply plan.
- `ReferenceSecretGenerate`: offline Go-only generation of 256-bit
  configuration secrets using the explicit `base64url-256` or `hex-256`
  profile. Borrow the result once through `Reveal` for a synchronous
  handoff; do not retain the borrowed bytes. Call `Destroy` on unused custody.
  No HTTP handler, configuration writes or credential storage are included.
- `StoreSet.RecoverVelocity`: one bounded, fail-closed recovery/activation.
- `StoreSet.Close`: permanent cancellation and bounded joining; repeated calls
  are safe, and a deadline does not reopen ownership.
- `ComposeProviders`, `ComposeWorkers`, `ComposeFeatures`: one sealed selected graph.
- `FeatureSet.Initialize`, `FeatureSet.OTP`: explicit startup and public Send access.
- `WorkerSet.ProcessDeliveryOne`: one explicit native delivery step, without polling.

Formatting is redacted and JSON/text serialization is denied for composition
inputs and handles. See Go documentation for exact errors and lifetime semantics.

## Security and adoption tradeoffs

PostgreSQL is authoritative; Valkey is an ephemeral projection. Recovery never
debits a counter or creates mutation intents. It restores original values,
observations and absolute expiry, not refreshed windows. Live primary ownership,
unknown history, corruption, missing native custody, lost acknowledgements,
incomplete coverage or exhausted bounds grant no store. Later counter calls
recheck the exact original primary/native chain without resetting its expiry.
No SQL transaction spans native IO.

Tenant scopes are selected at deployment, not accepted dynamically from requests.
Only one in-flight recovery per selected tenant is permitted; different selected
tenants can proceed concurrently. The primary owns cross-process exclusion.
Local configuration and copied handles do not grant takeover authority.

This slice deliberately does not renew healthy leases or reconcile a foreign
owner's opaque live marker. Existing handles become unavailable at their
original activation expiry. Cross-process recovery, continuous workers and
additional deployment topologies remain release work. Do not treat this module
as a production-ready login service.

## FAQ

**Why doesn't an empty deployment immediately accept traffic?** It cannot prove
the previous maximum window contained no unresolved work. The authoritative
journal lifetime starts at real insertion time, never one hour in the past.

**Can I inject a journal, health checker or effect callback?** No. The concrete
owned adapters are constructed once with paired opaque authorities. Dependencies
contain deployment resources, not a consumer-written identity workflow.

**Does the historical-origin integration fixture prove fresh bootstrap?** No.
It tests joint mechanics conditioned on established coverage. Only the separate
actual one-hour lane can prove genuine fresh warmup.

## Verification and release notes

### Selected magic-link signup

For already-issued prospective links after disabling signup, see
[retained callback policy refusals](magiclink_policy_refusal.md).

For request-selected magic-link email language, set
`MagicLink.Request.Delivery.RequestLocales = true` and list up to eight
canonical locales in `MagicLink.Request.Delivery.Locales`, default first.
Supply the configured email template ID and version for each locale. When
`HTTPMagicLink.Request` is selected, bounded `Accept-Language` influences only
the delivered email. Unsupported hints use the default. Keep the same effective
language order when retrying a request with the original idempotency key.
This option neither reads a saved preference nor localizes the response.

Configure `MagicLink.Request.Signup` with the same identifier comparison and
retirement key history used by other creation methods, plus its matching
versioned email-possession policy. Request/delivery retains prospective signed
creation without creating a user; consumption creates account, verified email,
empty factor authority, policy authority and session atomically. Existing
verified recipients sign in normally. The selected migration catalog includes
the owner registration and factor-provenance extensions without requiring the
password signup workflow or modifying installed history prefixes. HTTP
consumption receives the actual native issuer's proof limits.

The corrected prospective supersession family is keyed by original mailbox,
browser and policy rather than newly prepared IDs. When adopting it from an
experimental deployment, drain issuing workers and retained preparations and
expire outstanding old prospective grants before enabling the new profile;
mixed-version prospective issuance/rollback is not supported. Existing-recipient
families are unchanged. Neither this profile nor selected TOTP completion implies
public MFA enrollment or complete platform release qualification.

Integration tests require isolated loopback PostgreSQL and explicit native TLS
configuration. Apply/Plan/Check do not connect to Valkey; risk/OTP runtime tests
additionally require authenticated TLS Valkey. Missing fixture inputs fail.
The actual warmup test requires
`IDENTITY_REFERENCE_REAL_WARMUP=1` and a timeout exceeding one hour. No tests
contact existing application services. Exact coverage, mutation, interoperability,
clean-consumer and complete reference acceptance gates remain release requirements.
See [CHANGELOG.md](CHANGELOG.md).

## Selected factor management composition

For email-OTP factors, independently select
`MFAOTPEnrollmentConfiguration.ActiveStepUp`, with a consuming `PurposeStepUp`
policy and native origins/signing configuration. Leave its native `Primary` and
`Issuance` absent: the graph supplies actual current-session and OTP/delivery
owners. Password/OTP login must also be selected. The native
`FeatureSet.MFAOTPActiveStepUp` handle accepts action-bound `OtpSend`/`OtpVerify`;
the verification input names the original send and returns one factor-update
proof, not a session. Delivery uses the existing selected worker/sender.

Set `MFAOTPEnrollment.ActiveStepUp.UseStoredLocale` and select
`LocalePreferences` to localize active email-OTP step-up independently of
enrollment. The graph reads the completed password/MFA session's own preference
without granting write access. An absent or unsupported locale uses the
configured default; an unavailable preference prevents fresh code generation.
Exact retries retain the original locale and do not send a replacement code.

Set optional `ActiveStepUp.FactorManagement` with explicit proof/primary maximum
ages, leaving owner overrides and replacement selections absent.
`FeatureSet.MFAOTPFactorManagement` then supports optimistic rename with atomic
proof consumption and session revocation. Select `MFAOTPEnrollment.Listing` to
read safe labels after a fresh password/OTP signin. Selected migrations append
OTP proof/management and existing session-disposition histories; apply them
before initialization. No new HTTP routes are enabled. Native acceptance lives
in `TestReferencePostgresOTPAuthenticatedFactorRename` and
`TestReferencePostgresOTPFactorRenameCommitRecovery`; these do not qualify the
full MFA unit or remaining management variants.

For sole-active email-OTP removal, additionally set
`ActiveStepUp.FactorManagement.RemovalRecoveryPath` to
`authentication.RecoveryPathEmail` and select the full native `PasswordReset`
request/completion workflow. Leave `RemovalRecovery` absent: composition supplies
that actual owner and rejects incomplete selection. Apply the appended OTP
removal history before serving. An original fresh OTP action proof authorizes
`FactorUpdate(Remove)` with an empty name and current version. Recipient-reference
erasure, recovery-set retirement, proof consumption, factor generation, session
revocation and events commit atomically. Native removal, competing commands and
original COMMIT recovery are exercised by `TestReferencePostgresOTPFactorRemoval*`;
the removed-factor session cannot continue, and delivered email reset remains
usable. This selects no HTTP route, disable, replacement or weaker-factor
fallback.

For same-recipient email-OTP replacement, set
`ActiveStepUp.FactorManagement.Replacement` with an explicit recovery code
count. Apply the transactional Reference migration plan first. Then run the
source from `StoreSet.MFAOTPReplacementIndexMigrations` with the native Go
migrations runner in `MFAOTPReplacementIndexNamespace` before calling
`Initialize`. The latter history creates concurrent indexes and must not run
inside the transactional plan. Initialization rejects missing or invalid
indexes.

Call `MFAOTPFactorReplacement().FactorUpdate` with `mfa.Replace`, a fresh
factor-update proof, and the current factor version. Use the original
replacement handle with `MFAOTPReplacementConfirmation` to send and verify the
code through the existing delivery worker. The old factor and sessions remain
usable until confirmation commits; confirmation retires the old factor,
replaces its recovery set, and revokes existing sessions without issuing a new
session. The successor signs in through ordinary password/OTP. Replacement
adds no HTTP route and does not change ordinary rename, removal, or enrollment.
`TestReferencePostgresOTPFactorReplacement` exercises this complete flow.

For native OTP disable, select `ActiveStepUp.Disable` with positive proof/primary
maximum ages and `RecoveryPath: authentication.RecoveryPathEmail`. Leave its
`Primary`, `Sessions` and `Recovery` absent. Select complete `PasswordReset`
and include `identity.mfa.disable` in `ActiveStepUp.Native.AllowedPurposes`.
The graph supplies actual session/CSRF, OTP/delivery, recovery and effect owners.
Use `FeatureSet.MFAOTPActiveStepUp()` to send and verify a fresh challenge with
`StepUp.Purpose: "identity.mfa.disable"`, then pass that proof to the owner
returned by `FeatureSet.MFAOTPDisable()`. `OneFactor` requires the factor ID and
preserves unconfirmed OTP siblings; `AllFactors` requires an empty factor ID
and erases those siblings too. Both require the sole active OTP factor and
current usable email recovery. Apply the appended OTP disable and shared
session-disable histories before use. Original retries/recovery expose outcome
metadata only; they never redeliver proof or repeat erasure. Factor management
and HTTP are independent selections. Native one/all, competing commands and
actual COMMIT recovery are exercised by `TestReferencePostgresOTPDisable*`.
All-target has the native bound of 63 retained pending siblings, including
expired pending rows. Overflow rolls back the complete operation without
partial erasure; one-target preserves untargeted pending history.

Set `MFAEnrollmentConfiguration.ActiveStepUp`, then optional
`FactorManagement` with explicit primary/factor maximum ages. The graph supplies
the actual native primary and session-effect owners; caller-written overrides
are rejected. `FeatureSet.MFAFactorManagement` enables native rename without
requiring any management, step-up, regeneration or session HTTP route.

For transport, separately set `HTTPMFAFactorUpdate` with trusted origins and
the shared keyed rate namespace/key. Set `HTTPMFAActiveStepUp.Purposes` to include
`identity.mfa.factor-update` if HTTP should produce the proof. Selected origins
must be a subset of native step-up origins. Unselected routes and metadata are
absent; incomplete selected dependencies fail composition. Graph drain/close
guards apply to native and HTTP calls. Real-adapter journeys exercise fresh
TOTP proof, optimistic rename, rollback, session invalidation and original
outcome recovery; this is not complete MFA or platform release qualification.

For the single-active-TOTP removal profile, additionally select
`FactorManagement.RemovalRecoveryPath = authentication.RecoveryPathEmail` and
the real `PasswordResetConfiguration` request/completion owner with required
HIBP and delivery dependencies. Leave `RemovalRecovery` absent: the graph
supplies that native owner, rejecting caller substitutions. Selected migrations
append optional MFA v10 after v9; rename-only histories stay unchanged. Removal
erases factor material, retires its recovery-code sets and revokes all subject
sessions only while verified email and unambiguous usable password authority
remain current. Native removal does not select HTTP reset or management routes.
Select `HTTPMFAFactorUpdate.Actions` explicitly for removal and independently
select `HTTPPasswordReset` when HTTP recovery is wanted. Real native and HTTP
journeys prove removal → emailed reset → completion → new-password login without
resurrecting factors or reusing the revoked session. Other recovery paths and
general multi-factor management remain unfinished; explicit disable is described
above.

For same-profile pending TOTP replacement, additionally set
`FactorManagement.Replacement = &mfapostgres.TOTPReplacementConfig{RecoveryCodes: 10}`.
The graph supplies authentic URI/confirmation parent custody, current-session
authority and the session-owned atomic revocation effect; caller substitutions
are rejected. Selected migration history appends MFA v12 and disposition v4.
Native-only selection exposes no management HTTP route. Separately include
`mfa.Replace` in `HTTPMFAFactorUpdate.Actions` and select provisioning/confirmation
HTTP when desired; the graph freezes the transport code count from native policy.

Use the original session and CSRF for pending URI reveal and confirmation.
The predecessor and its recovery codes remain usable while the successor's codes
are non-authenticating. A later real authority read does not extend original
proof, primary or ceremony expiry. After confirmation, all prior subject sessions
are revoked; the new TOTP/recovery set supports ordinary password-first signin.
General multi-factor, other-method, trusted-device and administrative replacement
remain unfinished. Local slice behavior is not whole-unit release qualification.

## Independently selected verified-phone replacement

`StoreConfiguration.PhoneChange` selects the actual native replacement owner.
Supply its number policy, distinct send/update `ActionPrimaryConfig` audiences,
`PhoneChangeConfig` and `PhoneIssuanceConfiguration`; leave injected issuer,
risk evaluator/keys and notice delivery/templates zero. For cookie primaries,
leave their CSRF keys zero for injection from `PasswordVerification`. Select
real password verification, session, OTP, delivery and independent email/password
signin/reset owners. Register both action targets in password verification and
the selected SMS provider worker. No application-owned domain stores are needed.

Set `PhoneChange.Issuance.UseStoredLocale` and select `LocalePreferences` to
localize the new-number verification SMS. Supply an SMS template for every
configured locale. The authorized sender's supported preference is frozen
before generation. Retries reuse the retained message, even if the preference
changes. The old-number notification keeps its separate language policy.

`HTTPPhoneChange` independently selects cookie send/update/original recovery,
with trusted Origin, the existing signed browser-device profile and policy
revision. It requires shared durable HTTP rate storage. Do not also select
`HTTPPhoneVerification`: those profiles intentionally share one canonical send
path and conflicting selection denies. Native enrollment, removal and phone
login selections remain independent. Disabled HTTP contributes no route or
OpenAPI metadata.

Apply the selected reference migration plan before initialization/serving.
Replacement appends native kernel version1901 and password version26 after
their required removal predecessors, retaining all installed checksums and
operator history. Installing those predecessors does not enable removal routes.

Consumer journey: sign in through retained email/password, read the session ID,
obtain an action-bound send proof, submit exact old identifier versions and the
new number, capture the provider's SMS, obtain a distinct `identity.phone.update`
proof, and submit that proof with the original SMS command/code and a new retry
key. A committed response queues old-number notification and cascade cleanup;
it does not issue a replacement session or claim downstream cleanup finished.
Old identifier-bound sessions and the retired phone deny; new-phone and retained
email signin remain usable. Retry with the original key or use code-free
recovery; never interpret unknown as rollback.

## Explicit public phone signup

Select `StoreConfiguration.PhoneSignup` with the native SMS template, provider,
canonical number policy, request-key scope and phone identifier retirement policy.
It uses the configured OTP pre-auth, admission and session owners. Set
`HTTPPhoneSignup` separately for the trusted issuance actor and policy revision.
Without that HTTP selection the native graph opens no signup route or pre-auth
method. Existing enrollment may coexist; phone replacement shares the Send
route and cannot be selected in the same graph as public signup.

Apply the selected Reference migrations before serving. On first installation,
the consuming-custody, phone-purpose, identifier normalization, registration
and session purpose histories separate expansion from validation on populated
tables. If a legacy history was already applied, set its corresponding
`ExistingLegacyOTPCustody`, `ExistingLegacyPhonePurpose`, or
`ExistingLegacyIdentifierNormalization` field. Do not switch an applied
history to the other form. Keep `PhoneSignup`
selected to retain installed history when turning off its HTTP entry points.

To sign up, POST the `phone-signup` method with `identifier` and `remember` to
`/v1/session/preauth-issue` and retain the original flow and device cookies.
POST `flowID` and `number` to `/v1/phone/send-verification` with the original
`Idempotency-Key`. A 202 acknowledges the request without revealing number
availability. Submit `flowID`, the returned `sendCommandID`, and the received
`code` to `/v1/phone/verify`, without a new retry key. Fresh successful Verify
creates one verified phone account and returns the secure session cookie and
`X-CSRF-Token`. Read that session at `/v1/session/get`. Native original-command
recovery reports the outcome and never returns a second credential.

The executable `TestReferencePostgresPhoneChangeHTTPS` consumer in
`phone_change_integration_test.go` supplies complete configuration and exercises
public composition with genuine PostgreSQL, populated migration/reconstruction,
HTTPS and captured sender IO. From this module, run:

```sh
go test -race -tags=integration \
  -run '^TestReferencePostgresPhoneChangeHTTPS$' .
```

Use a task-owned PostgreSQL database at `IDENTITY_REFERENCE_POSTGRES_PORT` (loopback,
user `postgres`, database `identity_test`, disposable trust authentication).
The test creates and removes its own database. Never point it at existing data.
Complete phone/reset/MFA variants and full release qualification remain pending.

## Provider-deletion session continuation

Set `SSOProviderDeletion.Session` to a trusted native
`ssopostgres.ProviderDeletionSessionAcknowledgementConfig` and set
`SSOProviderDeletion.SessionProviderID` to one co-selected OIDC/OAuth2 SP
provider. The original login owner, tenant, organization and provider must
match. Retain the signing keyring for the receipt lifetime. Nil keeps existing
admission unchanged; this selection adds no HTTP route or cache owner.

Apply the selected transactional Reference plan first, including the native
source manifest, settlement, session-revocation and receipt histories. Then
run `StoreSet.SSOProviderDeletionSessionIndexMigrations` with the native
migrations runner under `SSOProviderDeletionSessionIndexNamespace` before
`FeatureSet.Initialize` and serving requests. The index is concurrent and must
not run inside the Reference transaction. Native expansions/validations retain
their separate history entries and bounded locks. There is no data backfill.
Code rollback retains these additive histories and original immutable manifests;
do not install a later legacy purpose expansion that discards their predicate.

The original browser admission freezes the source profile. A legacy admitted
deletion cannot adopt it from later configuration. Obtain
`FeatureSet.SSOProviderDeletionSession()` after composition; operations require
initialization, current native deletion authority and the exact original
provider/cascade/generation. Use `Manifest`, bounded `Candidates`, exact
`Withdraw`/`RetryWithdrawal`, and revision-checked `Settle`. `ObserveNonIssuance`
reports native proof, not absence inferred from a missing issuance. SP custody
always comes from the original composed login owner, never an operator input.

Only `Acknowledge` records the native signed terminal session receipt, and
`Apply` verifies that retained receipt before applying `identity/session`.
Neither page exhaustion nor session withdrawal closes another consumer or the
provider cascade. Exact retries retain native outcomes; unknown outcomes do
not authorize a successor. SAML continuation and the cache consumer are not
selected by this SP profile; co-selected protocol graphs remain unchanged.

`TestReferencePostgresSSOProviderDeletionSession` uses genuine password browser
admission and a real OIDC/JIT-issued session through public Reference composition.
It checks native withdrawal, settlement and receipt application with the other
eight consumers still pending. Run it with `-tags=integration` against the
disposable loopback PostgreSQL fixture described above.
