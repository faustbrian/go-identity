# Explicit native CAPTCHA site disablement

The stateless verifier and provider clients remain immutable. The opt-in
`risk/postgres.CaptchaSiteAuthority` owns one explicitly provisioned site's
durable enablement. This profile supports only revision **1, enabled** to
revision **2, disabled**. It does not expose a provider registry, secret store,
configuration editing, re-enable operation, browser API or terminalizer.

## Selection and installation

Supply `CaptchaSiteAuthorityConfig` with one canonical opaque site ID and
tenant ID, exact provider/site/API-profile/configuration-version tuple, policy
ID/version, existing authorization-owner namespace and bounded duration.
`NewCaptchaSiteAuthority` performs no IO, provisioning or authorization. Site
keys, hostnames and provider secrets never enter the lifecycle envelope.

Install `CaptchaSiteAuthorityMigrationSource` in the existing risk namespace
with a new migration version. It creates an empty table with its indexes and
constraints, not a scan or alteration of existing evidence. Then install one
separately versioned `CaptchaSiteProvisioningSource` for the reviewed exact
site. This bounded genesis insert is explicit trusted deployment input, not a
backfill or traffic-driven enrollment. Conflicting history fails; it cannot
re-enable a disabled site. Both sources are forward-only. Deploy/install them
before selecting the runtime profile; reverting runtime code leaves authority
and retained history intact.

Every managed native evidence repository must explicitly select the same
`Config.CaptchaSiteAuthority` and its matching immutable `CaptchaCustody`.
Construction accepts exactly one matching custody profile and policy version.
Missing primary state never creates a row or becomes allow. A nil selection
retains the original unmanaged immutable profile and makes no managed-site
claim. Do not mix unmanaged consumers into a site you claim is managed.
Reference's existing startup-selected CAPTCHA configurations are unmanaged;
this profile is a native Go selection, not an automatic Reference/HTTP change.

Install the real outbox adapter's `CanonicalLifecycleMigrationSource` through
the existing migration runner, including its no-transaction concurrent index
suffix. The same retained unique canonical event-ID index is required before
any canonical publication; a legacy-only contributor is rejected before
admission, including direct Coordinator preparation.

## Original command and authority

`NewCaptchaSiteDisableExecutor` takes the existing primary pool, selected site
authority, audit/outbox contributors, Coordinator configuration and independently
authenticated service-account `Caller`. Both admission and historical-query
policies must authorize exactly `identity.risk.captcha-site-disable` against
`identity.captcha-site` and that opaque site ID. The existing authorization
owner supplies the current service epoch; this profile neither creates actors
nor treats an actor ID as authentication.

Call `Prepare(ctx, originalCommandID)` once, retain the returned immutable
command, and submit it with `Execute`. Preparation reads current authorization
and the primary service epoch, then generates and retains a distinct random
event ID in the command fingerprint. Execute retries use the same command;
preparing again allocates a different intent and cannot alias a prior success.
`Recover(ctx, originalCommandID)` obtains the currently authorized original
command outcome without preparing another event or mutating the site.

The actual disable CAS, original command/event linkage, required audit and
canonical `captcha.site_disabled.v1` publication share the original Coordinator
Work. The native owner fences the current service epoch under its existing
primary authority lock and repeats the check at final commit. Occurrence time,
actor, policy and the actual version transition come from that owner and Work.
No second transaction, emitter, command journal or replay registry is created.

New native issuance checks enablement before provider IO. Issuance reservation
and apply, proof reservation, current proof check and finalization repeat the
same exact primary lookup under a share lock held through their transaction.
Disablement therefore cannot race a later protected commit. No lock is held
across provider IO. An already prepared/issued provider proof cannot bypass the
current-use check. Provider facts themselves remain facts, not authorization.

## Recovery and limits

Required effect failure rolls the site mutation back. An ambiguous commit
returns the existing unknown outcome; recover the original command, never
allocate a replacement event. Under the Coordinator's locked recovery phase,
the intact initial site row proves this owner did not commit, while the exact
retained disabled command/event proves commitment. Missing, foreign or corrupt
state remains unknown. Historical command results are not current permission.

Replay tombstones, original evidence timestamps and key custody are unchanged.
Cleanup/release remains available without positive current site authority.
The site row and disable linkage are retained permanently in this finite
profile; [the selected configuration-change profile](configuration-change.md)
is separate. Deletion, secret rotation and other canonical lifecycle profiles
remain unsupported. No whole-unit W2 or live-provider
qualification follows from this selected native path.
