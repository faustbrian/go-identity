# Authorization HTTP

This opt-in contribution serves `GET /v1/admin/permission-check` and
`POST /v1/admin/user-role-set`, each selected independently. Base HTTP does
not import it.

The actor is the current original session's verified user, read from the
configured session cookie on a host-mapped HTTPS tenant. Authorization
headers, request keys, request bodies, `Sec-Fetch-Site: cross-site` and
`Sec-Fetch-Mode: navigate` are refused. Each request charges the canonical
`rate.safe` quota (`SafeRate`, such as `*identityhttp.SafeRateLimiter`)
before the native owner runs; a known limit returns `429` with
`Retry-After`, anything else fails closed.

The query names one hypothetical question: `subject_kind`, `subject_id`,
`action`, `resource_type`, an optional `resource_id` and an optional
`revision`. Groups and attributes are not accepted; the facts are evaluated
as written, not looked up. Without `revision` the question is asked at the
catalog's current revision, which the answer echoes, so an allowed caller can
read the current revision this way. The native owner authorizes the actor
first, so a refused actor learns nothing about the question or the revision.
If a filled-in revision is refused and the catalog's current revision has
since moved, the question is asked once more at the new revision; a second
refusal is `409 revision_conflict`. If the revision did not move, the
refusal is about the question and stays `400`. An unavailable answer, which the owner gives when the
actor's authority changed during the check, is also asked once more before it
becomes `503`.

The response is only `{"decision":{"outcome":"allow"|"deny","revision":N}}`.
Errors are `{"error":code}` with `invalid_request` (400), `forbidden` (403),
`revision_conflict` (409), `misdirected_request` (421), `rate_limited` (429)
or `unavailable` (503). The OpenAPI operation documents the query, the cookie
security scheme and this closed response.

## User role set

`POST /v1/admin/user-role-set` replaces one user's complete direct role and
statement assignment. It needs the original administrator cookie session
under the administrator-write profile (a fresh password session with a TOTP
confirmation under fifteen minutes old), exact `Origin`, the stored session
CSRF synchronizer in `X-CSRF-Token` and exactly one `Idempotency-Key`.
`session.PrepareAdminRoleSet` checks that custody here and binds it to
`RoleSetIntent` of the exact request; the native owner (`RoleSetOwner`)
must recheck the session and compare the intent inside its protected Work,
which
`postgres.AdminRoleService.AdminUserRoleSetWithAdmission` does through an
admit hook. Each attempt charges the shared `rate.admin` quota (`AdminRate`)
first.

The body is exactly `{"user_id","role_ids","permission_ids",
"expected_version"}` with sorted, duplicate-free sets. An allowed change
answers `200` with the decision, the target's committed projection and its
authority version; a denial answers `200` with only the deny decision. Errors
are `invalid_request` (400), `forbidden` (403), `conflict` or
`catalog_revision_moved` (409), `misdirected_request` (421), `rate_limited`
(429) and `unavailable` (503). An unknown commit answers `202` with
`{"commit_outcome":"unknown","command_id"}`; reconcile it before another
attempt. A same-key retry returns the original outcome.
