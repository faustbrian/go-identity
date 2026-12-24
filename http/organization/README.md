# go-identity/http/organization

The opt-in [team field profile](team_fields.md) augments selected team create
and update requests on the existing original-key native owner. Raw team
create/update/list and ordinary organization fields remain unchanged; no
HTTP team-field read route or typed list projection is added.

`NewPasskeyReadFeature` and `NewOAuthReadFeature` separately select `Get` and
`MemberList` for a current passkey-only or ordinary social OAuth cookie.
Supply the matching `PasskeyReadConfig` or `OAuthReadConfig` with the genuine
native `PasskeyReadService` or `OAuthReadService`, its current `Sessions`, shared
`SafeRate`, secure session `Cookie`, mapped HTTPS `Network`, trusted `Now` and
bounded `MaximumDuration`. The typed ports accept the corresponding native
`organization.PasskeyReadRequest` or `organization.OAuthReadRequest` and are
implemented by the native `PasskeyReader` and `OAuthReader`.

The genuine passkey session owner must validate the current RP, credential
mapping and original known-empty factor fence. The genuine OAuth owner must
validate the current linked provider credential and original known-empty factor
fence. The transport does not infer that authority from historical metadata.
Passkey reads require a passkey-only, phishing-resistant session; social OAuth
reads require an ordinary single-factor OAuth session. MFA, enterprise SSO,
credential continuations and active-organization-bound sessions are not accepted
by these profiles. Newly enrolled factors invalidate the original empty fence.
No feature changes another profile's defaults or falls back to bearer access.

All three cookie profiles use the existing read routes, closed queries, safe
response projection and shared rate admission described below. Each feature
selects only its own cookie security scheme in OpenAPI. Selecting multiple
credential profiles for the same operation is a composition error.

`NewMFAPasswordReadFeature` separately selects `Get` and `MemberList` for a
completed password/MFA cookie session. Supply `MFAPasswordReadConfig` with the
genuine native `MFAPasswordReadService`, its current `Sessions`, shared
`SafeRate`, the configured secure session `Cookie`, mapped HTTPS `Network`,
trusted `Now` and bounded `MaximumDuration`. This does not change `NewFeature`'s
bearer profile or active-organization operations. Selecting both credential
profiles for the same route is a composition error.

This profile uses the existing `GET /v1/organization/get?organizationID=...`
and `GET /v1/organization/member/list?organizationID=...` routes. Member pages
accept an optional canonical decimal `limit` of 1..100 (default 100) and an
optional exclusive user-ID `cursor`. Get accepts only `organizationID`.
Authorization headers, duplicate session cookies, request keys, bodies,
trailers and caller-selected tenant or actor fields are rejected. The actual
native owner revalidates the completed password/MFA session, current factor,
membership and exact read policy; structural metadata grants no authority.
Responses retain the existing safe organization/membership/page projection,
no-store and nosniff headers. There is no bearer conversion, CSRF mutation,
refresh, credential issuance or active-selection change. Original acceptance
expiry is never renewed, and failed or late reads disclose no partial view.
Only selected reads and their configured cookie security scheme enter OpenAPI;
omitted features expose neither routes nor metadata.

`NewMFAPasswordSelfListFeature` explicitly adds current-self discovery through
the existing `GET /v1/organization/list?limit=...` route. Pass
`MFAPasswordSelfListFeatureConfig{Config: transport, Lister: nativeReader}`;
`transport` is the existing `MFAPasswordReadConfig`, and `nativeReader` is the
genuine native `organization.MFAPasswordReader`. Its narrow
`MFAPasswordSelfListService` port accepts the exact native
`MFAPasswordListOrganizationsRequest`. List-only construction does not require
`Config.Reader`. Set `Get` and/or `MemberList` and supply `Config.Reader` to
select those reads in the same organization feature. Do not separately compose
multiple organization features or credential profiles for these operations.

The self-list accepts exactly a required canonical decimal `limit` of 1..200
with no default and an optional nonempty opaque native `cursor` of at most
512 URL-safe characters. No target user, tenant or organization can be supplied.
The original completed password/MFA cookie reaches the native owner unchanged;
current factor, session, membership and per-organization policy remain native
authority. Responses use the existing safe organization metadata page, bytewise
organization-ID order and unchanged native continuation; an empty final page
contains `organizations: []`. Pagination is not a snapshot, so earlier additions
require restarting. Errors and expired acceptance disclose no partial page.
The shared safe rate limits and original expiry still apply, with no renewal,
bearer fallback, mutation or selection change. The old MFA read constructor and
the other cookie/bearer profiles do not enable this route implicitly.

`ActiveSet` and `ActiveGet` independently select exact-session active
organization endpoints. Supply the native `ActiveOrganizationService`,
current sessions and shared `SafeRate`. This profile uses an ordinary
single-factor password bearer over HTTPS. It does not accept session cookies,
MFA or passkeys.

Send `POST /v1/organization/active-set` with the original `Idempotency-Key`
and one JSON field: `organizationID` as a nonempty ID, or explicit `null`
to clear. The authenticated session supplies the session ID; the request
cannot target another session. The receipt contains session-transition metadata,
not the target organization. A matching retry returns the original receipt,
even if the session has since changed organization. Read current
selection with `GET /v1/organization/active-get`, which accepts no query or
body and returns `{"selected":false,"organization":null}` when unselected.
Invalid current organization authority is denied, not reported as absence.
Disabled endpoints expose neither routes nor metadata.

`PermissionCheck` independently selects the strict-bearer HTTPS
`GET /v1/organization/permission-check` endpoint. Supply the actual native
`PermissionChecker`, current sessions and shared `SafeRate`; neither `Service`,
role-reader nor administrative-rate ports are required. It checks only the
authenticated current member, not a caller-selected subject. Static owner/admin
roles grant management, not implicit application permission.

The query contains exactly `organizationID`, canonical positive decimal
`organizationVersion`, `action`, `resourceType` and `resourceID`. The epoch is
observed, not advanced, so MaxUint64 remains valid. This exact-resource profile
accepts no body, key, wildcard, arbitrary context, actor or tenant override.
Tenant/session/current membership and the immutable native catalog remain the
authorities. A successful response is `{ "decision": "allow", "organizationVersion": 3 }`
or explicit `deny` at the same epoch. Unknown outcomes, wrong native revisions,
expired evidence and failures expose no decision. Results are not cache leases.
Disabled selection exposes neither route nor metadata.

This projects the existing root `895ac99`/native `0d454b7` CheckPermission
contract: current organization epoch and exact typed action/resource selectors,
with trusted actor/tenant/context derived by owners. The historical generic
caller `Actor`, `TenantID`, `Context` and `PolicyVersion` request shape does not
override that authority. Context/conditional profiles remain unselected rather
than accepting ignored attributes or duplicating the authorization engine.

Supplying `MemberRoles` lets `POST /v1/organization/member/update` also take
`dynamicRoleIDs` (up to 31 custom role IDs) and, only together with it,
`teamIDs` (up to 32 team IDs). Each is the complete replacement set; an empty
array ends every direct custom role or team membership. With an unchanged
static role the member epoch is kept, so team, provider and directory grants
keep granting; a static-role change starts a new epoch and ends them. The
native owner also requires the individual role assign/revoke and team
add/remove decisions, and both sets are part of the original key's intent.
Bodies without the sets still go to `MemberUpdater`.

Custom-role CRUD is independently opt-in through `RoleCreate`, `RoleUpdate`,
`RoleDelete`, `RoleGet` and `RoleList`. Supply only the corresponding narrow
`RoleCreator`, `RoleUpdater`, `RoleDeleter`, `RoleGetter` or `RoleLister` owner,
current sessions and shared administrative (writes) or safe (reads) admission.
The existing `Service` interface is unchanged. All routes require a tenant-bound
verified bearer session over HTTPS; disabled flags expose no route or metadata.

Supplying `RoleDirectory` makes the selected `RoleList` route serve the catalog
`role.list` page instead of the custom-only page: the deployed static roles
first, then custom roles by ID, each tagged `kind` (`static` or `dynamic`).
`GET /v1/organization/role/list` then takes `organizationID`, a required `limit`
of 1..200 and an optional opaque `cursor` of up to 512 printable bytes, returned
unchanged from the previous page's `nextCursor`. Static entries carry the role
and the deployed `policyID`/`policyVersion`, never a stored role, version or
permission list. `RoleLister` is not consulted on that route.

`POST /v1/organization/role/create` requires the original `Idempotency-Key` and
exactly `organizationID`, caller-chosen canonical `roleID`, positive advanceable
`organizationVersion`, `name` (1..256 UTF-8 bytes) and `statements`.
`/v1/organization/role/update` additionally requires positive advanceable
`roleVersion`; its original key identifies a complete name/statement replacement.
Statements are an ordered array of at most 64 objects, each containing exactly
`permissionID`, `resourceID` and `effect` (`"allow"` or `"deny"`). The native
encoding budget is 8192 bytes; configure transport byte/field limits large enough
for the intended bounded profile. Empty statements grant nothing. Permission
registration, policy, deny precedence and mutation authorization stay native-owned;
wildcards, conditions, static-role IDs and duplicate exact statements are rejected.

`POST /v1/organization/role/delete` accepts only both IDs and their exact positive
advanceable versions, without a key or caller command. Deletion terminally retires
the role ID; retained bindings cannot revive it. Matching retries recover actual
original history under current action/query authority. Missing state never proves
success and unknown outcomes never authorize automatic redispatch. Receipts carry
organization epochs, not role/member versions or a current authorization grant.

`GET /v1/organization/role/get` requires exactly `organizationID` and `roleID`.
`/v1/organization/role/list` requires `organizationID`, canonical decimal `limit`
1..100 and optionally a nonempty exclusive ID `cursor`. Current manager/read
authority owns these snapshots; malformed or late results withhold the entire
result. Responses preserve ordered statement effects and empty arrays. Direct
and team binding APIs and permission checks remain native-only in this profile.

This transport adopts root organization `895ac99` and native `6bcfd9e` contracts:
the trusted authentication/actor/command envelope is derived by its owners, not
accepted in request JSON. The historical generic `StatementIDs` shape is replaced
here by the actual typed inline `RoleStatement` values referencing the immutable
native permission catalog; there is no separate statement store or policy engine.

Team creation/lifecycle is independently opt-in through `TeamCreate`,
`TeamUpdate`, `TeamDelete` and `TeamList`, using only its matching native
`TeamCreator`, `TeamUpdater`, `TeamDeleter` or `TeamLister` port, current
sessions and shared administrative (writes) or safe (list) admission. The
existing five-method `Service` remains unchanged. All routes are strict-bearer,
tenant-bound HTTPS; cookies never supply fallback authority.

`POST /v1/organization/team/create` requires the unchanged `Idempotency-Key`
and exactly `organizationID`, caller-chosen canonical `teamID`,
`organizationVersion` and bounded `name`. `/v1/organization/team/update`
additionally requires exact positive `teamVersion` and uses the original key.
`/v1/organization/team/delete` accepts exactly the two IDs and their positive
advanceable organization/team versions: no key, replacement name or command.
Native current manager/action/query authority and atomic effects remain the
owners. Rename preserves bindings; deletion terminally retires the team ID and
denies retained bindings without per-member fan-out. The native lifecycle
profile/migration and optional natural-delete lookup must be installed first.

Receipts report original organization policy epochs, not team/member versions
or current authorization, and do not fabricate a member projection. A matching
key/delete selector recovers only actual original history. Absence does not
prove deletion; unknown never authorizes redispatch. Preserve the safe original
binding and key/intent for current-authorized native recovery. To discover
current team versions, `GET /v1/organization/team/list` requires exactly
`organizationID`, canonical decimal `limit` 1..100 and optional nonempty exclusive
ID `cursor`. Actual native manager/team-read policy owns its safe bounded page;
errors withhold the entire page. Exact `GetTeam` remains native-only, with no
invented HTTP route. Disabled flags expose neither routes nor metadata.

Team membership is independently opt-in through `TeamMemberAdd`,
`TeamMemberRemove`, `TeamListMine` and `TeamMemberList`. Supply only the
corresponding native `TeamMemberAdder`, `TeamMemberRemover`, `MyTeamLister` or
`TeamMemberLister`, current sessions and shared administrative (writes) or
safe (reads) rate admission. Existing `Service` implementations need no new
methods. All four routes require a tenant-bound bearer session over HTTPS.

`POST /v1/organization/team/member-add` requires one unchanged
`Idempotency-Key`; `/v1/organization/team/member-remove` forbids keys and
naturally reconciles only original exact-binding history. Both accept exactly
`organizationID`, `teamID`, `userID`, `organizationVersion`, `teamVersion`,
`organizationMemberVersion` and `membershipVersion`. Versions are native
compare-and-swap observations, not authority. First admission uses membership
version zero; removal requires the exact positive binding version. Native
current team-write/query policy, organization admission and atomic effects
remain authoritative; absence does not prove removal, and readmission never
revives an old binding. Preserve safe unknown/recovery receipts without
automatic redispatch. Receipt before/after versions are organization policy
epochs, not team or membership versions.

`GET /v1/organization/team/list-mine` accepts exactly `organizationID`,
required canonical decimal `limit` 1..100 and optional nonempty exclusive ID
`cursor`. `/v1/organization/team/member-list` additionally requires `teamID`.
No caller-selected actor/tenant, body or key is accepted. Responses contain
safe current teams or exact active binding metadata, observed versions and
optional continuation, never authorization grants. Failure withholds the whole
page. Disabled selections expose neither routes nor metadata. Membership flags
do not implicitly enable the separately selected team CRUD routes; dynamic-role
and active-team APIs remain unselected.

Organization deletion is opt-in through `DeletionPlan` and `Delete`, each with
its native port (`DeletionPlanner`, `Deleter`), `LifecycleProofs` and
`LifecycleAudience`, sessions and shared AdminRate. Both strict-bearer HTTPS
POST routes need one unchanged `Idempotency-Key` and a native password proof for
the `identity.organization.delete` action.
`/v1/organization/deletion-plan` takes closed `organizationID`,
`organizationVersion` and `proofID` JSON and does not consume the proof. The
cascade ID is derived from the tenant, organization and request key, with
generation 1, so a keyed retry returns the retained plan. It returns the
plan's `planDigest` (unpadded base64url), `cascadeID`, `generation`,
`archivedAt` and `restoreEligibleAt`. `/v1/organization/delete` takes
`organizationID`, `organizationVersion`, `planDigest`, `reason` and `proofID`,
as v1's delete request does; any current owner may cite a retained plan with
their own fresh proof, which admission consumes. A committed admission returns
the cascade as `deletion-pending`; terminal deletion is a separate closure. A
placed hold is `forbidden`, an uninitialized hold is `hold_uninitialized`
(409) until the privacy administrator initializes it, and a stale or unknown
plan is `conflict`.
The plan route requires `DeletionCascadeKey`, a nonzero deployment secret: the
cascade ID is an HMAC-derived digest of the request key, so a returned or
journaled cascade ID cannot be used to recover the request key. Keep the secret
stable, or a keyed plan retry derives another cascade. The plan and delete
routes have separate native request-key scopes, so one `Idempotency-Key` may
serve both. Two deliberate differences from v1's delete request: `reason` is a
1..64 printable-ASCII reason code, as for archive and restore, rather than
free text; and the fresh `org:delete` requirement is carried by `proofID`, a
native password reauthentication for the delete action.

Archive and restore are independently opt-in through `Archive` and `Restore`.
Supply only the matching native `Archiver`/`Restorer`, the original password
`LifecycleProofs`, its exact `LifecycleAudience`, sessions and shared AdminRate.
The strict-bearer HTTPS POST routes `/v1/organization/archive` and `/restore`
require one unchanged `Idempotency-Key` and closed `organizationID`,
`organizationVersion`, `reason` (1..64 visible ASCII), `proofID` JSON. Obtain
distinct fresh native password proofs for the respective canonical actions.
Proof lookup never creates or renews authority; the native owner authenticates
and atomically consumes it only for new work. Matching-key history may use a
fresh current session and retained original proof. Preserve unknown receipts;
never automatically redispatch. Current owners may use native `GetLifecycle`
to discover an archived version; ordinary reads continue denying archive.
This is the native local lifecycle profile, not asynchronous external cascade
completion, external application write disablement or hard deletion. External
SSO/SCIM/integration links remain unselected. Restore does not revive canceled
invitations or any other terminal grants. Disabled selections expose no routes
or metadata, and do not require either lifecycle port or proof configuration.

Optional **bearer-only** HTTP integration for native organization creation,
explicit organization reads, metadata/role updates, member listing, admission/removal and original-key
invitation sending/resend, cancellation/rejection and once-only acceptance. Omit its
feature contribution to expose no organization routes or metadata. It imports
only transport-neutral organization contracts, never PostgreSQL.

Ownership transfer is independently opt-in through `OwnerTransfer`. Supply the
native `OperationService` as `Config.OwnerTransferer`, its original
`ReauthenticationSource` as `OwnerTransferProofs`, the configured
`OwnerTransferAudience`, current `Sessions` and shared `AdminRate`; neither
`Service` nor `SafeRate` is required. Strict-bearer HTTPS
`POST /v1/organization/owner-transfer` requires `Idempotency-Key` and exactly
`organizationID`, `targetUserID`, `organizationVersion`, `sourceVersion`,
`targetVersion` and `proofID` in JSON. Obtain that proof through the actual
password-verification owner for the owner-transfer action and audience.
The native owner authenticates original proof custody, freshness and current
authority, atomically consumes it with the role transition and protects the
last owner. HTTP never mints or renews a proof. Matching original-key history
can use the retained original proof with a fresh current session, even after
its first-use deadline; this is recovery, not another grant. Changed intent
does not execute. Preserve safe outcome/recovery metadata on unknown or late
failure; never automatically redispatch. Disabled selection exposes neither
route nor metadata. Configure the native action-proof and keyed-operation
migrations before selection.

Self-leave is independently opt-in through `MemberLeave`. Supply the actual
native `OperationService` as `Config.MemberLeaver`, current `Sessions` and the
shared `SafeRate`; no five-method `Service`, invitations or `AdminRate` is
required. `POST /v1/organization/member/leave` accepts exactly organization ID
and its positive advanceable `organizationVersion`. No target user/member
version, key, command or proof is accepted. The native owner derives self,
protects the last owner and atomically removes membership with scoped authority,
risk, audit and lifecycle effects. Natural repeats reconcile only actual
original metadata after departure; old intent cannot remove a readmitted
membership. No post-leave membership read or HTTP recovery route is added.
Preserve the returned safe recovery binding for current-authorized direct
native `RecoverOperation`; unknown never authorizes automatic redispatch.
Install the native self-leave lookup migration before selection. Disabled
selection exposes neither route nor metadata.

Current-user organization listing is independently opt-in through `List`.
Supply the native `OperationService` as `Config.OrganizationLister`, current
`Sessions` and shared `SafeRate`; no five-method `Service` or `AdminRate` is
needed. `GET /v1/organization/list?limit=20` requires a canonical decimal limit
1..200 with no default. Continue with the unchanged optional returned `cursor`
(at most512 bytes). No user, tenant or organization selector, body or key is
accepted. Responses contain `organizations` (an array, including empty) of
safe ID/name/slug/version views and optional `nextCursor`, never membership or
authority. Native current membership and per-organization policy filter the
page in bytewise ID order; earlier additions require restarting, not a snapshot.
Authority failures disclose no partial page. Disabling `List` exposes neither
its route nor OpenAPI metadata.

Slug availability is independently opt-in through `SlugAvailable`. Supply the
native organization `Service` as `Config.SlugAvailability`, current `Sessions`
and shared `SafeRate`; the five-method `Service` and `AdminRate` are not needed.
`GET /v1/organization/slug-available?slug=candidate` accepts exactly one bounded
lowercase ASCII slug query and one strict bearer header at the mapped HTTPS
tenant. Bodies, request keys and identity/organization overrides are forbidden.
The response is only `{"available":true}` or `{"available":false}`: advisory
tenant-local occupancy, including retained archived names, not a reservation or
promise that create/update will succeed. Membership is not required; current
candidate policy/session authority remains native-owned. Expiry, cancellation,
rate/source failure and denied authority disclose no availability. Disabling
the option exposes neither its route nor OpenAPI metadata.

Metadata replacement (`Update`) and static member-role replacement
(`MemberUpdate`) are independently selected. Supply the actual native
`OperationService` as `Config.MetadataUpdater` and/or `Config.MemberUpdater`,
with current `Sessions` and shared `AdminRate`. Neither selection requires
`Service` or `SafeRate`; existing five-method Service implementations remain
compatible. Native current authority, exact versions and last-owner protection
are not replaced by HTTP admission.

Owner-only invitation listing is independently opt-in through `InvitationList`.
Supply native `InvitationService` as `Config.InvitationLister`, current
`Sessions` and shared `SafeRate`; neither `Invitations`, `Service` nor
`AdminRate` is required. `GET /v1/organization/invitation/list` accepts
`organizationID`, required canonical decimal `limit`, optional `cursor` and
optional `status`. Without `status`, retain the 1–100 limit and exclusive
invitation-ID cursor (1–128 bytes). Select one to five distinct lifecycle values
(`pending`, `accepted`, `expired`, `cancelled`, `rejected`) as a single comma-
separated `status` parameter for a 1–200 limit and a native opaque continuation
(up to 512 bytes). For example, `status=pending,expired` selects both effective
states before pagination. Use the same organization and status set and URL-
encode the returned `nextCursor` unchanged on the next page. This is not
ListMine's opaque recipient cursor. Pages are current state, not snapshots,
so restart to see earlier additions.
Each request requires a current organization owner. Responses contain only
safe invitation views and optional continuation, never recipient addresses,
proofs or delivery custody; errors withhold the entire page. Disabled selection
exposes no route or metadata. No new migrations are needed beyond the selected
native invitation owner.

Invitation reads are independently opt-in through `InvitationGet` and
`InvitationListMine`. Supply the actual native invitation owner through
`Config.Invitations`; it implements the narrow `InvitationReader` port directly.
An invitation-read-only selection needs `Sessions`, shared `SafeRate`, network/clock
and timeout configuration, but neither the five-operation `Service` nor
`AdminRate`. No application invitation store or authority adapter is needed.
To additionally select exact recipient detail on the same get operation, supply
`Config.RecipientInvitationDetails` as the actual native `GetMine` owner. See
[recipient invitation detail](recipient_invitation_detail.md) for the explicit
query view and unchanged safe response.

Invitation sending is independently opt-in through `InvitationSend`. Supply
`Config.InvitationSender` as the actual native `InvitationOperationService` and
`Config.Invitations` as its underlying `InvitationService`, plus `Sessions`,
shared `AdminRate`, trusted network/clock and timeout configuration. A send-only
selection requires neither `Service` nor `SafeRate`. Install the existing native
request-key/preparation/expiry-fence and invitation/capability/delivery migrations
before selecting it. No application workflow or transaction adapter is required.

Invitation resend is independently opt-in through `InvitationResend`. Supply
the actual native `InvitationOperationService` as `Config.InvitationResender`,
current `Sessions` and shared `AdminRate`. Neither `Service`, `Invitations` nor
`SafeRate` is needed. Install the native resend and retained request-key/expiry
histories first. The recipient, role and original exclusive expiry are fixed;
the request cannot choose an address, proof, command or new deadline. Native
current owner/administrator and recipient security remain authoritative.
The returned delivery state belongs to the original command, even after later
resends or acceptance. No owner-only current-invitation read is substituted for
administrator recovery. A late observation error retains known commitment but
withholds delivery state; queued/accepted do not establish confirmed delivery.

Invitation cancellation is independently opt-in through `InvitationCancel`.
Supply the actual native `InvitationService` as `Config.InvitationCanceller`,
current `Sessions` and shared `AdminRate`; neither `Service`, `Invitations` nor
`SafeRate` is needed. Install its `InvitationCancelOperationMigrationSource`
before selection, in the native owner's bounded migration window. The request
has exact organization/invitation IDs and versions, with no Idempotency-Key,
caller command, recipient credential or proof. Current managers need invitation
permission, not organization-read permission. Natural repeats recover matching
original committed history; terminal or absent rows alone never prove success.
The response contains safe original correlation and `state: "cancelled"` only
for validated successful commitment, never membership or delivery projections.
Unknown outcomes remain explicit and do not authorize automatic redispatch.

Invitation expiry is independently opt-in through `InvitationExpire`. Supply
the real native `InvitationService` as `Config.InvitationExpirer`, current
`Sessions` and shared `AdminRate`; no five-method `Service`, invitation reader
or `SafeRate` is required. Install the native
`InvitationExpireOperationMigrationSource` and configure its registered
`ExpirationReasons` before selection. Strict-bearer HTTPS
`POST /v1/organization/invitation/expire` accepts exactly `organizationID`,
`organizationVersion`, `invitationID`, `invitationVersion` and `reason`.
Versions are positive advanceable exact integers; reason is a non-secret code
of1..64 bytes accepted by the native policy. No client request key, caller
command, proof, actor or tenant override is accepted. Current managers expire
and invalidate proofs atomically with required effects, without recipient or
organization-read permission. Matching natural repeats recover only actual
original history; terminal state or absent rows alone never establish success.
The response carries safe original correlation and `state: "expired"` only on
error-free validated commitment; late errors retain known commitment without
that success state. Unknown never authorizes redispatch. Disabled selection
exposes neither route nor metadata.

Invitation rejection is independently opt-in through `InvitationReject`.
Supply the actual native `InvitationService` as `Config.InvitationRejecter`,
current `Sessions` and the shared canonical `SafeRate`; no `Service`,
`Invitations`, `AdminRate` or `SecretRate` is needed. Install the independent
`InvitationRejectOperationMigrationSource` before selecting it. The exact four
organization/invitation ID/version fields select a naturally repeatable native
rejection, without a key, caller command or proof. Only the current verified
intended recipient has authority; membership and manager/read permissions are
neither required nor substitutes. The safe-rate budget is shared with other
safe routes, including its existing bounded, recorded emergency policy.
Matching retries return actual original metadata; terminal/absent rows alone
never prove success. `state: "rejected"` is present only for validated successful
commitment, with no membership or delivery projection. Unknown stays explicit.

Invitation acceptance is independently opt-in through `InvitationAccept`.
Supply the actual native `InvitationService` as `Config.InvitationAccepter`,
current `Sessions` and one shared `identityhttp.KeyedSecretRateLimiter` as
`SecretRate`. Despite the limiter's name, acceptance uses its original-command
API and **forbids Idempotency-Key**. No `Service`, invitation reader, safe or
administrative limiter is needed for acceptance alone. The native owner retains
the exact prepared mutation across phases: admission validates the original
signed challenge ID/lifetime and charges quota before any before-handler hook;
the handler executes that same preparation. The transaction consumes proof with membership,
authority, audit and lifecycle effects. No application domain adapter is needed.
`InvitationProofLimits` defaults to capability's parsing limits; configure the
issuer's matching bounded profile. The public accept token remains32..4096 bytes.

Keep a caller-generated canonical `commandID` before the original attempt.
Acceptance is once: re-posting a consumed proof may conflict and is not recovery.
Persist the returned safe `recovery` binding plus `organizationID`; supply them
with current authentication to native `RecoverAccept`. Recovery never resubmits
or infers success from membership. No HTTP recovery route is selected, and a
bare command ID cannot recover after losing the entire response. An unknown
outcome is not permission to allocate another command or replace the proof.

## Composition

The retained genuine PostgreSQL/HTTPS tests live in the nested `consumer`
test module. From that directory, set `GOLIB_ORGANIZATION_TEST_POSTGRES_DSN` to
an isolated disposable PostgreSQL database and run
`GOWORK=off go test -race -tags=integration -run '^TestInvitation.*GenuineHTTPConsumer$' -count=1 .`.
They consume the authenticated public transport/native modules, not a local
replacement. The ordinary transport module does not depend on Reference.

For the original organization/member operations:

1. Construct the actual native organization `OperationService` and its genuine
   session owner. Apply that owner's request-key/preparation and concurrent
   removal-lookup migrations before selecting direct operations. Existing native
   `Prepare*` APIs remain unchanged.
2. Construct one base `identityhttp.SafeRateLimiter` shared with other safe
   routes and one `NewAdminRateLimiter` using a genuine shared
   `ratelimit.StrictAtomicBatchBackend`. PostgreSQL rate stores require their
   native atomic schema. The caller owns those stores and lifetimes.
3. Supply the copied exact host/proxy/input-bound `Network`, actual `Sessions`,
   native `Service`, trusted `Now` and bounded `MaximumDuration` in `Config`.
   Never infer tenant or client IP from arbitrary headers or body input.
4. Call `NewFeature(FeatureConfig{Config: cfg, Create: true, Get: true,
   MemberList: true, MemberAdd: true, MemberRemove: true})`. Each operation is
   independently opt-in. Pass the resulting contribution through
   `identityhttp.NewOperationDescriptors` and `NewRouter` (or the corresponding
   documented composition), sharing the same network policy. Use the base
   bounded HTTP server for raw IO/write deadlines and body closure.

The same `*AdminRateLimiter` also implements directory-sync administrative
admission through `AdmitDirectorySync`. Only the exact
`identity.sso.directory-sync-start` and `identity.sso.directory-sync-cancel`
operation IDs are accepted. These attempts share the organization actor,
tenant and trusted-IP budgets, backend and denial auditor; denial events retain
the exact directory operation ID. A nil error grants admission, while audited
limit denials return bounded retry-after duration. `Admit` remains limited to
its existing organization operations.

Use `AdmitSCIMConnectionCreate(ctx, facts, authenticatedUser)` for exactly
`identity.scim.connection-create`. It returns `AdminRateResult` and the same
typed transport rate errors as `Admit`, debits the same atomic actor, tenant and
trusted-IP buckets on every attempt, and records the actual SCIM operation in
mandatory denial auditing. Obtain `facts` from the trusted network resolver and
the user from the actual current authenticated session; this method does not
authenticate, authorize creation or accept a caller-selected operation ID.
It selects no SCIM route, CSRF profile, credential issuance or persistence.

`AdmitSCIMConnectionTokenRevoke(ctx, facts, authenticatedUser)` uses those
same budgets for exactly `identity.scim.connection-token-revoke`. It audits
that operation on denial, charges exact retries, and grants no authority to
withdraw a credential.

`AdmitSCIMConnectionUpdate(ctx, facts, authenticatedUser)` uses the same
budget for exactly `identity.scim.connection-update`; it charges every
original or retried attempt and grants no authority to change mappings.

`organization/postgres.OperationService` implements `Service` directly. No
application organization store, command journal, transaction adapter or identity
engine is required. The transport authenticates once for current actor-rate
custody; the native owner independently retains its actual final authorization,
session, protected risk, membership and atomic commit fences.

## Selected wire contract

| Operation | Exact route | Request |
| --- | --- | --- |
| Create | `POST /v1/organization/create` | JSON `name`, `slug`; required original `Idempotency-Key` |
| Update | `POST /v1/organization/update` | JSON `organizationID`, exact `organizationVersion`, `name`, `slug`; required original key |
| Get | `GET /v1/organization/get` | Required query `organizationID` |
| List my organizations | `GET /v1/organization/list` | Required `limit`1..200 (no default), optional unchanged opaque `cursor`; no target selector |
| List members | `GET /v1/organization/member/list` | Query `organizationID`, optional exclusive `cursor`, `limit` 1..100 (default100) |
| Add member | `POST /v1/organization/member/add` | JSON `organizationID`, target `userID`, `role`, `organizationVersion`, `memberVersion`; required original key |
| Update member role | `POST /v1/organization/member/update` | Same fields as add, with positive exact organization/member versions; required original key |
| Remove member | `POST /v1/organization/member/remove` | JSON `organizationID`, target `userID`, exact positive organization/member versions; **no key** |
| Leave organization | `POST /v1/organization/member/leave` | JSON `organizationID`, exact positive advanceable `organizationVersion`; self only, **no key** |
| Accept invitation | `POST /v1/organization/invitation/accept` | JSON original `commandID`, `organizationID`, `invitationID`, exact positive `organizationVersion`, `invitationVersion`, private `token`; **no key** |
| Send invitation | `POST /v1/organization/invitation-send` | JSON `organizationID`, exact positive `organizationVersion`, target `recipientUserID`, existing verified `recipientIdentifierID`; required original key |
| Resend invitation | `POST /v1/organization/invitation/resend` | JSON `organizationID`, exact positive read-only `organizationVersion`, `invitationID`, `invitationVersion` 1..MaxUint64-2; required original key |
| Cancel invitation | `POST /v1/organization/invitation/cancel` | JSON `organizationID`, `invitationID`, exact versions 1..MaxUint64-1; **no key**; native-allocated original command and natural-repeat recovery |
| Get invitation | `GET /v1/organization/invitation/get` | Default: required `organizationID`, `invitationID`, native **owner-only** `Get`. Opt-in recipient view: `view=recipient`, required `invitationID`, no `organizationID`, native `GetMine` |
| List organization invitations | `GET /v1/organization/invitation/list` | Required `organizationID`, `limit` 1–100 (1–200 with optional comma-separated `status`); optional native `cursor`; native **owner-only** authorization |
| List my invitations | `GET /v1/organization/invitation/list-mine` | Optional opaque `cursor`, `limit` 1..200 (default100); current verified recipient, no membership required |

Every request requires exactly one syntactically strict Authorization Bearer
header containing the native opaque session token. Cookies are ignored as
authority, never a fallback. HTTPS and an exact configured tenant host are
required. No browser-origin/CSRF-cookie workflow is selected; the canonical
descriptor's narrow bearer exception does not enable other mutations.

Mutations accept a closed JSON object only: unknown, duplicate/case-alias or
missing names, nulls, fractional/overflowing versions, query/trailer alternatives
and identity/tenant/actor/command overrides fail before owner IO. The membership
`userID` is a target selector, not a claimed acting identity. Member version zero
on add means never admitted; removal requires a positive exact version. Header
and body/query limits come from the base bounded decoder. IDs remain
case-sensitive; names and slugs retain the root module's validation. Caller
correlation and command IDs are not accepted; the owner supplies correlation.

Create/update/add/member-update/send/resend forward the **single unchanged original key** to the actual native
owner. Matching retries recover that original command; changed intent conflicts.
The transport never reconstructs an old bearer, refreshes original evidence,
chooses another command ID, retries automatically or interprets a timeout as
rollback. Removal remains a naturally repeatable exact-version operation. Its
native owner must prove an actual matching historical receipt under current
authority; a missing member or tombstone alone cannot manufacture success.

## Rates and denial auditing

The identity-platform `API_OPERATIONS.md` canonical `rate.admin` row owns the
fixed limits: actor30/minute, tenant100/minute, trusted full-IP60/minute. All three
are admitted atomically by the existing shared strict backend; no per-item
fallback, local rate engine or emergency administrative budget exists. Share
immutable namespace, HMAC key and policy identities across all administrative
routes. Rotating these identities resets effective budgets and is an explicit
deployment decision, not a routine key refresh.

Each HTTP attempt receives a fresh owner-generated **rate debit** command, not
an application mutation ID or client idempotency key. Repeat/keyed HTTP retries
still consume the shared HTTP budget. Ambiguous admission grants no authority
and is never automatically redispatched. The required bounded `Denied` callback
records limit and infrastructure denials without actor, tenant, IP, credentials,
submitted values or underlying diagnostics. Audit failure itself fails closed.
Protected native domain audit and risk counters remain separately mandatory.

`AdmitPrivacyArchiveHold(ctx, facts, operationID, authenticatedUser)` accepts
only `identity.privacy-export.hold-place` and
`identity.privacy-export.hold-release`. Supply resolver-owned HTTPS tenant
facts and the actual current authenticated actor, not the target user. Both
operations and their retries debit the same administrative budgets, and denial
auditing retains the exact operation ID. A nil error admits the attempt; audited
limits return `ErrRateLimited` with bounded retry-after duration. Unavailable
admission or failed auditing returns `ErrRateUnavailable` without a retry hint.
This method grants no hold authority and selects no route or persistence policy.

Reads use the actual base `rate.safe` owner, including its documented bounded
emergency behavior. Neither rate owner authenticates or authorizes a mutation.

## Invitation discovery and current reads

Select `NewFeature(FeatureConfig{Config: cfg, InvitationGet: true,
InvitationListMine: true})` to expose only those two routes and their concrete
OpenAPI operations. Omitting either flag omits that route and its metadata.
Configure the actual native invitation migrations, delivery status owner and
recipient-page index before selection. The native `Get` remains owner-only:
being the invited recipient, including after acceptance, does not grant it.
Recipient discovery uses `ListMine`, never a caller-supplied recipient/address.
Separately supplying `cfg.RecipientInvitationDetails` opts into
`?view=recipient&invitationID=...` on this same get route. That explicit view
forbids `organizationID` and delegates only to native `GetMine`; it does not
alter manager `Get` or fall back between views. An empty or unknown `view` is
invalid. Without the selected port, the recipient view is neither admitted nor
advertised. Both forms return the same safe `invitation` wrapper.

Both reads use the same strict bearer/current-session and shared `rate.safe`
boundaries as other safe reads. For `ListMine`, the native owner separately
revalidates current session, self policy and exact verified recipient identifier
ID/version. Removing
verification or replacing that identifier removes its discoverable invitations;
an invitation or cursor never authenticates anyone or grants membership.

Responses project only invitation ID, organization ID, role, status, version and
expiry, without email, recipient identifiers, creator, capability, delivery
effect/digest/ciphertext or internal authority. `Get` wraps one `invitation`;
`ListMine` always returns an `invitations` array, including when empty, and an
optional `nextCursor`. Status is `pending`, `accepted`, `expired`, `cancelled` or
`rejected`. Native natural expiry projects `expired` at its exclusive boundary.
All retained installed states are discoverable; this is not a pending-only list.

Pages are current-state keysets ordered by bytewise invitation ID, not snapshots.
Return the subject-bound opaque cursor unchanged (at most 512 bytes); it grants
no authority, cannot move between subjects/tenants and is revalidated natively.
Restart the listing to observe additions before the current position. After
native or independently selected HTTP acceptance, member and invitation reads
observe its actual committed state without a positive authority cache.
This read-only selection enables neither invitation mutations nor Reference
composition. Select sending or acceptance independently as described here;
other invitation mutations remain unavailable.

## Invitation sending and current delivery state

The selected send route owns no invitation proof or delivery retry loop. The
native owner allocates the original command and invitation IDs and atomically
commits invitation, single-use proof, encrypted delivery, protected audit and
lifecycle effects. Submit the same exact key and original input for a matching
retry; changed recipient, organization/version or configuration conflicts.
Never supply an address, acting identity, tenant, command ID or invitation ID.

The response keeps `committed`, `commitOutcome`, original `commandID`,
`invitationID` and safe `recovery` scope separate from the current `invitation`
metadata and `deliveryState`. It returns no membership, proof, email, provider
reference or delivery effect ID. A separate current owner-authorized native
read supplies the metadata/status within the original HTTP read deadline. If
that read fails or panics, the response retains the actual original committed
outcome with its error status but omits current metadata; that failure is not
rollback and must not cause a replacement send. Noncommitted/unknown outcomes
do not perform a current projection.

`queued` is durable local admission, `attempting` is a recorded attempt, and
`accepted` is provider acceptance—not confirmed `delivered`. Rejection, bounce,
cancellation, unknown, retry wait, expiry, exhaustion, supersession and transient
failure remain distinct. HTTP retries charge the same shared administrative
budgets and never redeliver proof. Sending does not select HTTP acceptance or
resend. The independently selected native-backed acceptance handler consumes
the delivered proof exactly once.

## Results, recovery and security

Responses are bounded explicit no-store/nosniff JSON, never credentials,
redirects or internal authority vectors. Success is200; malformed input400,
denial403, last-owner/conflict/limit409, rate429 with bounded ceiling
`Retry-After`, and unavailable/unknown503. Wrong paths/methods retain404/405;
unknown tenant hosts deny. Native errors and panics never expose diagnostics.

Inspect `commitOutcome` even when status/error is non-success. Only a validated
actual committed receipt sets `committed`. `unknown`, `not_committed`, conflict
and in-progress remain distinct. A post-dispatch timeout cannot erase a known
original outcome. `commandID`/`recovery` contain safe original scope, not a
receipt or permission by themselves. Persist them when needed, together with
the original request/key; use the native owner's current-authorized
`RecoverOperation` for explicit recovery. No extra recovery HTTP route is
selected. Never resubmit an unknown operation with a replacement key.

For the original five operations, `State` offers detached principal metadata to
trusted synchronous middleware through the base real pipeline. Detached request headers still
contain credentials: never log or retain them. Hooks cannot rewrite immutable
owner inputs, extend original proof validity, replay stages or emit credential
headers/trailers. After-handler observation means an attempt, not a commit.
All dependencies are borrowed, no goroutines are started, and earlier caller
cancellation wins. Callers retain raw body and server cleanup ownership.

## Active-team preference

`NewActiveTeamSetOperation` constructs the opt-in adapter for
`POST /v1/organization/team/active-set`. It accepts a canonical `teamID` or
explicit `null`, the selected session cookie, the stored-session synchronizer,
and exactly one idempotency key. Supply a native owner that checks the current
session, synchronizer, and membership, and invokes the provided safe-rate
admission before mutation or recovery disclosure. A transport check does not
authorize the command. The existing organization feature does not mount this
adapter automatically.

## Tradeoffs / FAQ

- **Other invitation mutations, teams or active selection?** The existing
  composition does not select them; additions use explicit constructors.
  These need their own native profile and transport contract, not fallback
  through this one.
- **Does a role or recovery scope grant access?** No. Current native authority
  is checked again; last-owner protection is never a transport decision.
- **Can I use an in-memory fake as shared production rate storage?** No. The
  strict atomic port requires actual strong, durable, indivisible ownership.
- **Does OpenAPI prove durability?** No. Wire tests prove transport; the separate
  genuine native integration proves session/authorization/SQL commit behavior.
- **Who closes borrowed stores?** The application, after requests finish. Closing
  `AdminRateLimiter` only prevents new calls; it does not close its backend.

Public API reference is the Go documentation for `Service`, `InvitationReader`,
`InvitationSender`, `InvitationSendResponse`,
`Config`, `FeatureConfig`, `NewFeatureWithMiddleware`, `AdminRateConfig`,
`AdminRateLimiter`, `State`, and the explicit response DTOs. Release notes are in
[CHANGELOG.md](CHANGELOG.md).
