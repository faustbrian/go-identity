# Changelog

## Unreleased

- Bind the target kind into `RoleSetIntent`.

- Answer `409 revision_conflict` for a refused filled-in permission-check
  revision only when the catalog's current revision moved; otherwise `400`.

- Add `POST /v1/admin/user-role-set`: the original administrator cookie
  session under the administrator-write profile, exact Origin, the stored
  session CSRF synchronizer and one Idempotency-Key reach a `RoleSetOwner`
  that rechecks the session and the bound `RoleSetIntent` inside its Work;
  shared rate.admin is charged first. A moved catalog revision answers `catalog_revision_moved` and an
  unknown commit `202` with its command ID.

- Add the authorization HTTP module with `GET /v1/admin/permission-check`:
  the current session's verified user asks one hypothetical question on the
  host-mapped tenant, canonical rate.safe is charged first, cross-site
  requests and navigations are refused, a raced filled-in revision is retried
  once (then `409`), and only the decision and its revision are returned.
