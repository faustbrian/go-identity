# SCIM HTTP

## Repair one mapped Group source

Select `ManagedConnectionReconcileConfig.GroupSourceRepair` with the actual
native cookie Group-repair owner and shared administrator budget. Use the
existing `POST /v1/scim/connection-reconcile`, original session cookie, stored
synchronizer, exact trusted Origin and original Idempotency-Key. Only Apply,
limit one and the initial empty cursor are accepted.

Only the native registered child's committed source repair and settled checkpoint
permit `Update: 1`. Unknown outcomes expose no success or cursor; repeat the
original selector/key unchanged. This option admits no generation, grant or
general repair. It is mutually exclusive with `MembershipWithdrawal`, whose
Remove1-only result remains unchanged. Omission retains default dry-run.

## Delete one managed connection

Select `NewManagedConnectionDeleteFeature` with the native cookie deleter and
the shared admin quota. Send `POST /v1/scim/connection-delete` over HTTPS with
the ordinary session cookie, its stored `X-CSRF-Token`, and the exact trusted
`Origin`. The JSON body contains only `connectionID` and `expectedVersion`.
Do not send a bearer, query or `Idempotency-Key`.

A confirmed response returns `deletion.localAuthorityDenied` and the exact
`deletion.cascade` ID, generation and cleanup disposition. Pending status
means provisioning is already denied, not that cleanup or user removal
has completed. After `outcome_unknown` or a lost response, repeat the same
selector using the same session. The optional native `commandID` is only
correlation metadata, not a credential or a replacement retry key.

## Managed catalog discovery

Choose `NewManagedDiscoveryFeature` for Schema and ResourceType list and item
GETs under `/scim/v2`. Use the same native owner, protocol quota and Group
member ceiling as the advertised User and Group collection routes. Send one
issued provisioning bearer with no query, body, cookies or preconditions.
Use literal Schema URNs and ResourceType IDs in the item paths. The native
owner authorizes both resource types before admission and checks current
authority again before returning a document or a lookup miss. This feature
does not enable the advertised collections, ServiceProviderConfig or Bulk.

`NewManagedServiceProviderConfigFeature` independently selects the canonical
GET `/scim/v2/ServiceProviderConfig` for managed bearers. Supply capabilities
derived from the actual mounted operations and the same effective native
limits and quota as those routes. The exact OpenAPI response also validates
the native output before it is disclosed. By default Bulk is not advertised.
For a mounted managed Group-only Bulk route, construct capabilities with
`scim.NewServiceProviderCapabilitiesWithGroupBulk(nativePolicy, operations...)`
including `scim.Bulk`. Discovery reports that immutable policy's operation and
payload limits, plus Bulk's PATCH and ETag support; it does not imply User or
mixed Bulk or filtering/sorting. The payload limit must fit both configured
raw and decoded ingress limits. Password changes remain unsupported. Do not
combine this constructor with `NewBulkFeature`, which owns the same discovery
operation under its separate Bulk profile.

## Managed bearer Group-only Bulk

Select `NewManagedGroupBulkFeature` with `ManagedGroupBulkConfig` to mount only
`POST /scim/v2/Bulk`. Supply the native `ExecuteManagedGroupBulkProtocol`
owner, its immutable `Request` and `Response` policies, actual HTTPS tenant
hosts and the same atomic `Rate` owner used by other SCIM protocol routes.
The native maximum payload must fit both the network raw and decoded limits.
Select managed ServiceProviderConfig separately with those same policies.

Send one issued managed SCIM bearer and an `application/scim+json` BulkRequest.
An original `Idempotency-Key` is optional; the transport does not allocate
commands, cache results or retry execution. The native owner authorizes the
actual tenant, bearer and connection before one shared quota admission and
owns bounded Group POST/PUT/PATCH/DELETE graph execution and original-result
replay. A successful response preserves the complete native BulkResponse.
There is no cookie authority or preprovisioned fallback. User and mixed Bulk,
resource routes and discovery are not enabled by this constructor.

## Managed bearer Group and acyclic User DELETE Bulk

Select `NewManagedGroupAndUserDeleteBulkFeature` with
`ManagedGroupAndUserDeleteBulkConfig` instead of `NewManagedGroupBulkFeature`
for the same canonical `POST /scim/v2/Bulk`. Bind exactly the native
`ExecuteManagedGroupAndUserDeleteBulkProtocol` owner. This profile supports
Group POST, PUT, PATCH and DELETE plus acyclic User DELETE. User POST, PUT,
PATCH and cyclic User operations are not selected; this is not a generic
mixed-resource Bulk executor. The existing Group-only constructor is unchanged.

Supply the matching immutable native request and response policies, actual
HTTPS tenant hosts, and the same atomic protocol quota as other SCIM routes.
The native payload limit must fit both raw and decoded ingress limits. Send
one issued managed bearer and a bounded `application/scim+json` BulkRequest;
an original `Idempotency-Key` is optional. The shared HTTP envelope forwards
the actual tenant, original body and credential without parsing native
operations, allocating commands, caching results or retrying execution.

Native current authority and profile validation precede one quota admission,
including on replay. Native execution owns per-operation resource limits,
graph semantics, source withdrawal and durable original-result recovery.
Only complete bounded native BulkResponse bytes are disclosed; a failure
does not prove rollback. Cookie authority, alternate credentials, query,
conditional headers and trailers remain unsupported. Resource routes and
discovery are not enabled by this constructor.

## Managed bearer Bulk with opt-in User Create

Use `NewManagedBulkFeature(ManagedBulkConfig)` as an alternative on the same
canonical `POST /scim/v2/Bulk`. Every profile enables Group POST, PUT, PATCH
and DELETE. Set `UserCreate: true` to select acyclic User POST and independently
set `UserDelete: true` to select the existing acyclic User DELETE profile.
Both flags default to false. User PUT, PATCH and User cycles are unsupported.
The existing Group-only and Group-plus-DELETE constructors keep their profiles.

Bind `ExecuteManagedBulkProtocol` through a native wrapper capturing exactly
the same immutable `Request`, `Response`, `UserCreate` and `UserDelete`
selection. This is a trusted assembly contract: the flags describe OpenAPI,
and the native owner alone parses and authorizes supported operations. The
HTTP transport does not inspect native policy or add an enforcement engine.
Use the actual HTTPS tenant hosts and the existing shared atomic SCIM quota;
the native payload ceiling must fit both raw and decoded ingress limits.

A User create child uses `method: "POST"`, exactly `path: "/Users"`, a unique
request-local `bulkId` and its own User `data` object, with no `version`.
An acyclic Group child may refer to that User's request-local Bulk ID under
the native graph contract. Send one issued managed bearer and a bounded
`application/scim+json` BulkRequest; an original `Idempotency-Key` is optional.
Original command custody, native resource limits, current authority, one shared
quota admission and durable replay remain with the existing owners. Only a
complete bounded native BulkResponse is disclosed. No new parser, result cache,
transport retry, resource route or discovery operation is selected.

## Managed bearer Bulk with opt-in User Replace

Select `NewManagedBulkWithUserReplaceFeature(ManagedBulkConfig)` instead of
`NewManagedBulkFeature` for the same `POST /scim/v2/Bulk` operation. It adds
acyclic User PUT while retaining all Group methods and the independent
`UserCreate` and `UserDelete` flags. Existing constructor profiles and their
OpenAPI documents do not change. User PATCH and User cycles remain unavailable.

A User replace child requires `method: "PUT"`, canonical `path: "/Users/{id}"`,
the strong original `version` and complete writable User `data`, including
`schemas` and `userName`. Omitted optional writable fields follow the native
complete-replacement contract; `active: false` is not an omitted value.

Bind the existing `ExecuteManagedBulkProtocol` port to an immutable native
owner that explicitly supports this replacement profile with exactly the same
request/response policies and POST/DELETE flags. This HTTP selector does not
enable a native method, change Reference composition or prove native PUT
execution and recovery. Consume that owner only after its writable/recoverable
profile is published. The shared bounded transport preserves the actual
tenant, issued bearer, original body and optional outer `Idempotency-Key` in
one native call and one shared admission. It adds no operation parser, second
authorization, command owner, cache or retry. Resource routes and discovery
remain independently selected.

## Managed bearer Bulk with independently selected User PATCH and PUT

Select `NewManagedBulkWithUserMutationsFeature(config,
ManagedBulkUserMutations{Patch: true})` for acyclic User PATCH on the same
`POST /scim/v2/Bulk` route. Set `Replace: true` only when User PUT is also wanted.
`ManagedBulkConfig.UserCreate` and `UserDelete` stay independent, and all Group
methods remain available. PATCH-off selections reuse the existing constructors
and emitted OpenAPI unchanged. No standalone User route or discovery is added.

A PATCH child supplies `method: "PATCH"`, one canonical `/Users/{id}` target,
its required strong original `version`, and `data` containing the PatchOp
`schemas` URN and nonempty ordered `Operations`. Each add/replace operation has
a value; a pathless assignment supplies an object. Remove has a path and no
value. These are method-specific wire shapes, not a second attribute mapper:
native policy owns writable fields, extensions, operation limits, source effects
and acyclic-only enforcement. Child versions are not outer conditional headers.

Bind the opaque `ExecuteManagedBulkProtocol` port to the published native
`ExecuteManagedBulkWithUserMutationsProtocol` with identical Patch/Replace,
POST/DELETE and request/response selections. The native owner retains the exact
original child Work, committed successor and unextended authority for recovery.
The shared HTTP handler forwards the actual tenant, issued bearer, complete
original body and optional outer `Idempotency-Key` unchanged in one call and one
admission; it adds no authentication, command, cache or retry mechanism. This
wire selector alone does not compose or verify native or Reference execution.

## Managed bearer mixed search

Select `NewManagedRootSearchFeature` for `POST /scim/v2/.search` only. Bind
the real native mixed Search executor, the shared SCIM protocol quota and
the same explicit Group member bound as co-selected Group routes. Send an
RFC 7644 SearchRequest with one current managed bearer and no query, cookies,
conditional headers, trailers or idempotency key. The native owner applies
both resource policies before admission, evaluates the combined query in
one scoped snapshot and returns one bounded User/Group ListResponse.
Individual User/Group endpoints are selected independently.

## Rotate one managed provisioning bearer

Select `NewManagedRotationFeature` for `POST /v1/scim/connection-rotate`.
Use the existing native cookie rotator, ordinary session cookie, exact trusted
HTTPS Origin, `X-CSRF-Token` and shared secret quota. Supply only
`connectionID` and `expectedVersion` in JSON. There is no Authorization header,
client idempotency key or alternate request channel.

The first confirmed commit returns the redacted successor connection,
`previousBearerDisposition: "revoked"`, and a new `bearer` paired with its
nonsecret `tokenID`. The old bearer stops working without an overlap period.
Save the new pair with the connection version. An exact retry or committed
recovery returns only the redacted connection and disposition; it never
recreates a lost bearer. Existing directory records are not changed.

## Update a managed connection's mappings

Select `NewManagedMappingUpdateFeature` to mount only
`POST /v1/scim/connection-update`. Supply the native
`scimpostgres.NewManagedConnectionCookieUpdater` built from the existing
managed service and retained browser synchronizer keys. Share the existing
admin rate limiter. The route requires one ordinary administrator session
cookie, exact HTTPS Origin, `X-CSRF-Token`, and an original `Idempotency-Key`.
It does not accept an Authorization header as an alternate channel.

Send `organizationID`, `providerID`, `connectionID`, `expectedVersion`,
`deprovisionPolicy: "remove-membership"`, and the full selected `mappings`
array (required `userName`, optional `displayName`). The native owner checks
current fresh `org:scim-write` and fences the original session synchronizer
in the mapping transaction. Success returns the original redacted
`connection` at the next version, including an exact same-key retry.
Retain the original key and intent after an uncertain response. The same
provisioning bearer and existing directory records remain in place.

## Revoke one managed provisioning bearer

Select `NewManagedTokenRevokeFeature` to mount only
`POST /v1/scim/connection-token-revoke`. Use the existing native managed
connection service and shared admin quota. Send one explicit fresh
administrator session bearer with native `org:scim-credentials` authority
and a JSON body containing `connectionID`, `expectedVersion` and `tokenID`.
Cookies and provisioning bearers do not authorize this route. Query fields
and client idempotency keys are rejected.

Select `NewManagedCreateFeatureWithTokenID` to obtain the nonsecret token ID
alongside the first confirmed issued bearer. Save it with the connection ID
and version. A Create replay discloses neither bearer nor token ID. The
default Create constructors keep their existing wire response.

Exact withdrawal returns only `{"propagation":"revoked"}`. If the original
outcome is uncertain, repeat the same identifiers with current authority.
Native custody recovers the original committed result without withdrawing
any successor or sibling. This route does not delete the connection, change
directory resources, or issue another bearer.

## Managed bearer conditional Group DELETE

Select `NewManagedGroupsDeleteFeature` for
`DELETE /scim/v2/Groups/{resource_id}` only. Send one issued SCIM bearer and
the original strong `If-Match`, with no body. One optional `Idempotency-Key`
can alias the original native request; the same request also replays without
a key. Alias reuse for a different request returns a conflict. Success is
exactly empty `204`, including original replay. This does not remove member
Users or Groups, and does not select any other operation.

## Managed bearer conditional Group PATCH

Select `NewManagedGroupsPatchFeature` for
`PATCH /scim/v2/Groups/{resource_id}` only. Send one issued SCIM bearer, the
original strong `If-Match`, and a bounded `application/scim+json` PatchOp body.
The native owner validates and applies ordered operations, including typed
members, under its configured Group ceiling. It owns exact original-request
replay and atomic version checks; the handler forwards the validated Group,
ETag and Location. A stale version returns `412`; an exact replay does not
apply the patch twice. Group PUT and reads are independently selectable.

## Managed bearer conditional Group Replace

`NewManagedGroupsReplaceFeature` selects only
`PUT /scim/v2/Groups/{resource_id}`. Use `ExecuteManagedAdmittedGroupReplace`
with the existing HTTPS tenant policy, native SCIM limits, explicit member
ceiling and shared protocol quota. Supply the issued Group connection bearer,
the original strong `If-Match`, and the complete `application/scim+json`
Group. Missing writable fields follow native replacement semantics; member
types and references must resolve in the selected connection.

Success returns the native `200` Group with its exact ETag and Location. An
equivalent headerless retry can recover that original result after fresh
authority and quota admission, without a second mutation. Changed input cannot
replay the first write. The transport accepts neither a client retry key nor
cookie authority and enables no other operation.

## Managed bearer Group Create

Select `NewManagedGroupsCreateFeature` to enable `POST /scim/v2/Groups`.
Use the same native connection authority, rate owner and explicit member
ceiling as other selected Group operations. The handler accepts a bounded
Group JSON body and issued bearer; it rejects client idempotency keys and
does not map fields or retry native writes. An authorized creation returns
the native Group with `201`, its strong ETag and canonical HTTPS Location.
Other methods, Group reads, User routes and discovery are not selected.

## Managed bearer Group reads

`NewManagedGroupsSearchFeature` independently selects `POST /scim/v2/Groups/.search`.
Send one issued managed bearer and a bounded `application/scim+json`
SearchRequest. The native owner applies Group filters, sorting, pagination,
projection and the explicit `MaximumMembers` ceiling after one shared SCIM
protocol admission. The result is a scoped Group ListResponse. Use the same
member ceiling and quota as any selected Group Get/List route; zero permits
only empty Groups. No query, cookies, conditional headers, trailers or
Idempotency-Key are accepted. User and mixed search remain separate.

`NewManagedGroupsReadFeature` independently selects
`GET /scim/v2/Groups/{resource_id}` and `GET /scim/v2/Groups` through
`EnableGet` and `EnableList`. Supply `ExecuteManagedAdmittedGroupRead`, the
native limits and explicit member ceiling, the router's HTTPS tenant policy,
and the same atomic rate backend and key as the other SCIM routes.

Send an issued SCIM bearer. Get allows projection and returns the native
representation and exact ETag. List allows bounded filter, sort, pagination
and projection and returns one native snapshot. Native current authority
precedes quota use and resource reads. Neither route accepts cookies as
authority, conditional or range reads, or a request body.

## Managed bearer conditional User Replace

`NewManagedUsersReplaceFeature` separately selects only
`PUT /scim/v2/Users/{resource_id}`. Supply the native
`ExecuteManagedAdmittedReplace` owner, its matching limits, the HTTPS tenant
policy, and the same atomic rate backend, namespace and key as the other SCIM
routes. Send an issued SCIM bearer, one original strong `If-Match`, and the
complete `application/scim+json` User within the smallest configured body limit.

Native authority owns writable-attribute omission, exact precondition
comparison, protected mutation and original-command replay. Success returns the
native 200 User, ETag and Location. A request with the same original input may
recover that result without a second mutation; failure alone does not prove
rollback. No browser-cookie authority, client retry key, query, trailer,
automatic retry, or neighboring method is selected.

## Managed bearer conditional User PATCH

`NewManagedUsersPatchFeature` selects only
`PATCH /scim/v2/Users/{resource_id}`. Supply `ExecuteManagedAdmittedPatch`,
its effective SCIM limits, the router's HTTPS tenant policy, and the same
atomic rate backend, namespace and digest key as the other SCIM routes.
For example, with those existing owners:

```go
feature, err := scimhttp.NewManagedUsersPatchFeature(scimhttp.ManagedUsersPatchConfig{
    Network: network, Executor: nativeManagedConnections, Limits: nativeLimits,
    Rate: sharedProtocolRate, MaximumDuration: 5 * time.Second,
})
```

Forward the original singleton `If-Match` and a UTF-8 `application/scim+json`
PatchOp within the smallest configured raw, decoded and SCIM bounds. Native
authentication, PATCH validation and authority precede quota admission;
current precondition comparison, the mutation and replay use the original
native command. No caller request key, cookies, query, trailers, or retry
cache is used. A success returns the native 200 User with its exact ETag
and canonical Location. A denial exposes no partial User or version, and
does not itself prove rollback. Other methods remain independently opt-in.

## Managed bearer conditional User Delete

`NewManagedUsersDeleteFeature` selects only canonical
`DELETE /scim/v2/Users/{resource_id}` with an issued managed SCIM bearer.
Supply the public native `ExecuteManagedAdmittedDelete` owner, its effective
SCIM limits, explicit HTTPS tenant policy, and the same strict atomic protocol
backend, namespace and digest key as the other selected SCIM routes:

```go
feature, err := scimhttp.NewManagedUsersDeleteFeature(scimhttp.ManagedUsersDeleteConfig{
    Network: network, Executor: nativeManagedConnections, Limits: nativeLimits,
    Rate: sharedProtocolRate, MaximumDuration: 5 * time.Second,
})
```

The router supplies the exact unescaped resource segment. One `If-Match` value
is forwarded unchanged; the native owner retains required/strong-version
validation (428/400), current comparison (412), deprovision policy and atomic
membership-source withdrawal. Native current bearer/connection/organization/
operation authority and request preflight precede one shared `rate.protocol`
attempt, before command or protected effects. Headerless retries enter the same
native authority and admission window and recover the original tombstone-backed
204 without another mutation. No caller key, command journal or cache is added.

No query, body, trailer, content encoding, other conditional/range header or
Idempotency-Key channel is accepted. Ambient cookies never supply authority;
this bearer-only route needs no CSRF token. Success is exactly empty 204, with
no Content-Type, ETag, Location or cookie. Failures retain bounded redacted SCIM
Errors and existing outer transport envelopes; quota denial includes the bounded
positive Retry-After. No partial output is disclosed, and failure alone does not
prove a native effect rolled back. Original request/native deadlines control.

Importing or omitting this feature exposes no route or metadata. Combine its
disjoint Operations with other selected features under the canonical `scim`
feature ID; it selects no read, other write, search, Groups, discovery or
connection lifecycle. Owners must support concurrent requests. The synchronous
gate borrows its context only for the native call; no invocation is retained,
goroutine started, automatic retry made or local quota fallback selected. The
outer server retains body closure and raw-IO/write deadlines.

## Managed bearer User Create

`NewManagedUsersCreateFeature` selects only `POST /scim/v2/Users` with an
explicit issued managed SCIM bearer. Supply the public native managed owner,
its matching effective limits and HTTPS tenant policy, and the same strict
atomic protocol backend/namespace/key used by other selected SCIM operations:

```go
feature, err := scimhttp.NewManagedUsersCreateFeature(scimhttp.ManagedUsersCreateConfig{
    Network: network, Executor: nativeManagedConnections, Limits: nativeLimits,
    Rate: sharedProtocolRate, MaximumDuration: 5 * time.Second,
})
```

The raw `application/scim+json` body is bounded by the smallest native body,
transport raw-body and decoded-byte limit before forwarding. UTF-8 charset
and identity encoding are supported; other media/encodings fail as SCIM 415.
Native schema decoding owns duplicate/case-collision rejection, writable
fields, extensions, password policy and resource budgets. No transport request
key, client identity, mapper, credential store or command authority is added.
Queries, trailers, conditional/range headers and every Idempotency-Key channel
are forbidden. Cookies never supply bearer authority; this selection needs no
CSRF token or browser session.

The native owner authenticates and authorizes the current connection, then
charges one shared atomic `rate.protocol` attempt before mapping or durable
effects. Each HTTP attempt re-enters that authority/admission window; native
canonical command identity, replay and ambiguous-outcome handling remain its
existing owner's responsibility. No local quota fallback, response cache or
automatic retry exists.

Success returns the exact bounded native resource as SCIM 201 with its unchanged
strong `ETag` and authoritative `Location`, without cookies. The native profile
must use `Provisioning.BaseURL` equal to the canonical effective HTTPS origin
plus `/scim/v2`. The Location must name its canonical native resource ID at
that exact origin/path, agree with `id`/`meta.location`, and its ETag must agree
with `meta.version`; inconsistent or unsafe native output is not disclosed.
Native failures return redacted SCIM Errors, never partial data, Location or ETag;
no-store/nosniff applies throughout. A 503 after a native failure does not prove
that a mutation was rolled back.

Importing or omitting this feature installs no route. Combine its disjoint
Operations with Get/List/Bulk under the canonical `scim` feature ID as below.
It selects no collection GET, User Get, other write, search, Groups, discovery
or managed connection lifecycle route. The server retains raw-IO/write
deadlines and body closure; the feature starts no goroutine or detached work.

## Managed bearer User Get

`NewManagedUsersGetFeature` selects only canonical
`GET /scim/v2/Users/{resource_id}`. Importing this package or omitting the
feature exposes no route. Supply the same public managed native owner, effective
limits, HTTPS host policy and shared atomic protocol quota as User List:

```go
feature, err := scimhttp.NewManagedUsersGetFeature(scimhttp.ManagedUsersGetConfig{
    Network: network, Executor: nativeManagedConnections, Limits: nativeLimits,
    Rate: sharedProtocolRate, MaximumDuration: 5 * time.Second,
})
```

The canonical router supplies the real `resource_id` path value: one unescaped,
case-sensitive resource segment, never a query-selected ID, alias or broad
prefix. Only `attributes` and `excludedAttributes` query scalars are accepted;
each decodes once under the transport limits. Native schema/projection rules,
current bearer/connection/organization/policy authority and the final disclosure
fence remain native-owned. One shared atomic `rate.protocol` attempt occurs
after native authorization and before the resource read. Missing, denied,
repeated or ambiguous admission cannot disclose a resource or version.

Success preserves the complete bounded native `application/scim+json` resource
and exact strong `ETag`; the version can be used unchanged by a later supported
mutation. The native document retains its own `meta.location`; GET does not
add a redundant `Location` header. Errors disclose no partial resource or ETag.
No-store/nosniff applies throughout. Send exactly one explicit issued SCIM
bearer; cookies never supply fallback authority. Bodies, trailers, content
encoding, idempotency keys, conditional reads, ranges and `If-Match` are not
supported by this leaf. It does not retry requests or select a collection read,
write, search, Groups or discovery. Combine disjoint operations under the
canonical `scim` feature ID as below; retain server raw-IO/write deadlines.

## Managed bearer User List

`NewManagedUsersSearchFeature` independently selects `POST /scim/v2/Users/.search`.
Use `ManagedUsersSearchConfig` with the native managed Search executor, the
same network policy and limits as the router/native profiles, and the existing
shared SCIM protocol quota. Send one issued SCIM bearer and a bounded
`application/scim+json` SearchRequest, for example:

```json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName sw \"example-\"","attributes":["userName"],"startIndex":1,"count":10}
```

Native authorization and request planning precede quota admission and the
scoped User snapshot. Results use the same ListResponse as GET. Search
accepts no query, cookies, conditional headers, trailers or Idempotency-Key.
Its selection does not expose GET, Group or root search.

`NewManagedUsersListFeature` selects exactly `GET /scim/v2/Users` using an
issued managed SCIM bearer, not an administrator session. Supply the public
`scimpostgres.ManagedConnectionService` as `Executor`, its matching native
`Limits`, the same HTTPS tenant-host policy as the outer router, and the same
strict atomic protocol backend/namespace/digest key as other SCIM routes:

```go
feature, err := scimhttp.NewManagedUsersListFeature(scimhttp.ManagedUsersListConfig{
    Network: network, Executor: nativeManagedConnections, Limits: nativeLimits,
    Rate: sharedProtocolRate, MaximumDuration: 5 * time.Second,
})
```

The native owner authenticates the issued bearer, resolves its persisted
connection and current organization/policy authority, then supplies only its
configured client and tenant to the single shared `rate.protocol` charge.
The trusted host tenant must match before any debit. Missing, repeated, failed
or ambiguous admission cannot disclose a success; client, full IP and tenant
budgets are atomic, with no local fallback. Every new HTTP read is a fresh
quota attempt. Original native authority/deadlines remain in force afterward.

Supported query parameters are exactly `filter`, `sortBy`, `sortOrder`,
`startIndex`, `count`, `attributes`, and `excludedAttributes`. Scalars decode
once under configured URL/decoded/field bounds; duplicate/case-alias names,
unknown parameters and malformed escapes/UTF-8 or overflowing integers deny
before native work. Signed decimal pagination within Go's native integer range
is forwarded without inventing defaults: the root owner applies RFC 7644
normalization, zero-count behavior, default/maximum page size, filter/sort/
projection semantics and snapshot bounds. This transport does not implement
another filter, pagination engine or response allocator.

Send one explicit `Authorization: Bearer <issued SCIM bearer>` header. Cookies
never supply fallback authority. Bodies, trailers, `If-Match`, content encoding
and every idempotency-key channel are forbidden. Success is the complete bounded
native `application/scim+json` ListResponse, unchanged and no-store/nosniff;
SCIM errors retain their redacted status/type and known rate retry hint.
Errors and invalid/oversized native output disclose no partial page.

No User Get-by-ID, writes, search, Groups or discovery is selected or advertised
by this factory. It retains canonical owner ID `scim`; explicitly combine its
disjoint Operations with other selected SCIM factories under one `NewFeature`
as below. Separate generic authentication middleware is not supported on this
native-owned handler; configure the same network policy and server IO deadlines
on the outer router.

## Managed administrative reads

`NewManagedReadFeature` independently selects exactly
`GET /v1/scim/connection-get?connectionID=<canonical ID>` when `Getter` is
supplied and `GET /v1/scim/connection-list?organizationID=<canonical ID>&limit=1`
when `Lister` is supplied. Omission exposes no administrative route or metadata.
The feature retains canonical owner ID `scim`. To coexist with `NewBulkFeature`,
explicitly combine both factories' disjoint operations into one `scim` feature:

```go
combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{
    ID: "scim",
    Operations: append(bulkFeature.Operations(), managedFeature.Operations()...),
})
```

Install only `combined` in `FeatureServices`; do not select both original
features separately, which would correctly reject duplicate owner IDs.

Supply the public `scimpostgres.ManagedConnectionService` for either or both
ports, configured with the actual session and organization authorization owners
and its installed `ManagedConnectionsMigrationSource`. No write configuration
is needed. The native owner retains current administrator, `org:scim-read`,
primary-read, cursor scope and final authority checks. Supply that same actual
`SessionService` separately for transport authentication and rate subjects; no
caller-submitted actor, ambient cookie or anonymous fallback supplies authority.

```go
feature, err := scimhttp.NewManagedReadFeature(scimhttp.ManagedReadConfig{
    Network: network,
    Sessions: sessions,
    Getter: nativeManagedConnections,
    Lister: nativeManagedConnections,
    SafeRate: sharedSafeRate,
    Now: time.Now,
    MaximumDuration: 5 * time.Second,
})
```

Use the same network configuration for the HTTPS router, and the same shared
`SafeRateLimiter` as other safe endpoints. Select `WithMiddleware` when real
decode/authenticate/admit/handle phases are needed. The transport admits trusted
IP and the currently authenticated tenant-scoped subject under canonical
`rate.safe`, including its existing bounded, recorded emergency policy only
when the shared rate backend is unavailable. Session authority failure denies
before rate admission; it does not downgrade to anonymous admission.

Send exactly one explicit `Authorization: Bearer <native session>` header.
IDs are exact canonical nonzero 22-character values. List requires canonical
decimal `limit=1..200`, with optional native opaque `cursor` on subsequent pages.
Cursors remain bound to the native tenant and organization; pages are live
primary reads ordered by connection ID, not retained snapshots. Bodies,
trailers, unknown or duplicate query fields and all idempotency-key channels
are forbidden. No Origin or CSRF token is required for this bearer-only read.

Get returns a safe connection projection; List returns `connections` (always
an array) and optional `nextCursor`. Each projection contains `tenantID`,
`organizationID`, `providerID`, `connectionID`, `mappings` (`source`, `target`,
`writable`), `deprovisionPolicy` and `version`. No bearer, digest or reusable
authority is serialized. Failures disclose no partial page. All responses are
no-store/nosniff JSON; owner failures are redacted. This selection does not
enable ConnectionCreate, provisioning writes, credential issue or Bulk.

For a pending connection whose provisioning mappings have been removed, Get
and List retain the same scope, policy and version with `mappings: []` and
`mappingsDisposed: true`. Ordinary rows keep their existing nonempty mappings
and omit the marker. Use `ManagedConnectionReadView` or
`ManagedConnectionReadListResponse` to decode the new state. The marker is not
deletion completion. Upgrade all readers before enabling optional native
mapping disposal; old binaries cannot read the disposed row. Create, update
and rotation keep the existing write-response contract.

## Managed connection creation

`NewManagedCreateFeature` selects only
`POST /v1/scim/connection-create` through the catalog's explicit bearer-only
alternative. It does not change the cookie/CSRF default or enable cookie
authority, reads, Bulk, provisioning, rotation or deletion. Supply the native
`scimpostgres.ManagedConnectionService` configured with `Writes`, its actual
session owner, the same shared `organizationhttp.AdminRateLimiter` used by other
administrator routes, native SCIM mapping limits and matching HTTPS network
policy. Install the native managed-connection and existing request-key/audit/
lifecycle histories before selecting the route.

```go
feature, err := scimhttp.NewManagedCreateFeature(scimhttp.ManagedCreateConfig{
    Network: network, Sessions: sessions, Creator: nativeManagedConnections,
    AdminRate: sharedAdminRate, Limits: nativeLimits,
    Now: time.Now, MaximumDuration: 5 * time.Second,
})
```

Send exactly one verified native administrator session bearer and one unchanged
`Idempotency-Key`. Ambient cookies are ignored, never a fallback. The canonical
shared atomic admin budget admits the actual authenticated actor, host-mapped
tenant and trusted full IP on every attempt, including retries. Denials require
the existing auditor to retain `identity.scim.connection-create`; there is no
process-local fallback. The native owner independently enforces current
administrator, organization and `org:scim-write` authority through creation.

The strict `application/json` body contains only `organizationID`, `providerID`
and `mappings` (1..128 objects containing required `source`, `target`, `writable`).
Organization IDs are canonical. Provider IDs retain their exact bounded visible
ASCII spelling without path/query/fragment separators. Mapping paths use the
selected native core-User profile; native fields and write policy still govern
which target mappings are supported. Queries, trailers, duplicate/unknown JSON
fields, caller actor/tenant/command and alternate request-key channels deny.
The supplied network limits bound body, decoded content, fields and depth.

A successful response contains `connection`, using the safe projection above.
Only a newly confirmed native invocation also contains sensitive `bearer`;
retain it securely and never log the response. An exact original-key retry
returns the stable connection without a bearer. The HTTP layer stores no
response or credential and does not reconstruct one on retry. After an uncertain
response, retry the identical intent with the original key, not a new command
or key. Failure, wrong-scope output or unavailable authority reveals neither a
credential nor a partial projection. No-store/nosniff headers apply throughout.

This factory also retains owner ID `scim`; combine its disjoint Operations with
the read/Bulk factories under one explicit `identityhttp.NewFeature` as above.

## Bulk protocol

Use `scimhttp.NewBulkOnlyFeature` with a `BulkOnlyFeatureConfig` when the
configured bearer has only Bulk and discovery, as in the Reference profile.
Both routes use the same native executor. Discovery and OpenAPI retain Bulk
child PATCH/ETags and the exact effective limits without claiming collection
filtering or sorting. Use `NewBulkFeature` to preserve the existing generic
Bulk composition contract.

`scimhttp.NewBulkFeature` selects exactly `POST /scim/v2/Bulk` and
`GET /scim/v2/ServiceProviderConfig`. Nothing is installed by importing the
module. Use the same configured network policy for the feature and the
identity HTTPS router. Every enabled host must resolve to the resource tenant
proved by the native executor before rate admission or work starts.

Pass the configured `scimpostgres.BulkService` as the executor, after
installing its required migrations and bootstrapping its native authority.
Use a shared strict-atomic rate backend, a deployment namespace, a stable
owned 32-byte digest key, a clock and bounded deadlines. Reuse the same quota
settings for both operations and independent HTTP instances; rotating the key
or namespace resets effective quotas. No local fallback exists.

```go
feature, err := scimhttp.NewBulkFeature(scimhttp.BulkFeatureConfig{
    Network: network, // identityhttp.NetworkConfig used by routerPolicy
    Executor: nativeBulk,
    Rate: scimhttp.ProtocolRateConfig{
        Shared: sharedRate, Namespace: "identity-protocol",
        Key: rateDigestKey, Now: time.Now, MaximumDuration: time.Second,
    },
    MaximumDuration: 5 * time.Second,
})
if err != nil {
    return err
}
operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{
    Features: []identityhttp.Feature{feature},
})
if err != nil {
    return err
}
handler, document, err := identityhttp.NewRouter(routerPolicy, operations, nil)
```

Configure the real HTTP server's read/write bounds; a context cannot interrupt
an arbitrary caller body reader. These handlers cannot expose separate generic
middleware authentication phases because the native executor owns the only
authentication and holds current authority through the operation. The common
router still owns network admission, exact route selection and optional CORS.

Send a SCIM bearer via `Authorization` and a BulkRequest with
`Content-Type: application/scim+json`. The server limits the raw body to the
executor's advertised size; only identity content encoding is accepted.
`Idempotency-Key` is an optional header alias, not a command identifier. Retry
the same input, and the same header if supplied, after an uncertain result.
The transport never streams partially settled children. Discovery returns
the actual Bulk capability and limits; unrelated CRUD and reconciliation
routes are not installed. Both endpoints consume a fresh atomic quota attempt
even when the executor returns a retained result.
