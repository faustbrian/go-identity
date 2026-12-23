# Changelog

## Unreleased

- `/v1/admin/user-delete` answers 409 `ownership_unbounded` when the target
  owns more organizations than the sole-owner check reads.

- Add `NewUserDeleteFeature`, POST `/v1/admin/user-delete` as an identity
  feature: the current original administrator session with a fresh password
  and TOTP confirmation, exact Origin, the stored CSRF synchronizer and one
  Idempotency-Key, then rate.admin, then the native `UserDeleteOwner`, which
  rechecks the session inside its Work. `UserDeleteIntent` binds the
  admission to the exact request under its own operation label. Answers 200
  with the pending cascade admission, 202 for an unknown commit, 403
  `self_target` naming `/v1/deletion/request`, and 409 `sole_owner` or
  `last_administrator`.
- Both administrator writes answer 503 only when nothing was committed:
  retry with a new Idempotency-Key. An owner answer that fails validation or
  an error outside the owner's closed set now answers 202
  `commit_outcome: unknown` (with `command_id` when known) instead of 503;
  retry with the same key or reconcile before a new attempt.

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
