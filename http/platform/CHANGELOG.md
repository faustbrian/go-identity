# Changelog

## Unreleased

- Role create and update accept `statement_ids` in any order and sort them
  bytewise before calling the owner, so an unsorted list is no longer an
  opaque `invalid_request`. A repeated ID is refused with
  `{"error":"invalid_request","field":"statement_ids"}`
  (`ErrDuplicateStatementIDs`); error bodies gain the optional `field`
  member. The OpenAPI schemas document both, and that the Idempotency-Key
  fingerprint covers the sorted set, so a same-key retry with the IDs in
  another order replays.
- Add the platform authority catalog routes: POST
  `/v1/platform/permission-statement/{create,update,delete}` and
  `/v1/platform/role/{create,update,delete}`. They answer only on the
  control-plane tenant's HTTPS host, for the current original administrator
  cookie session with a fresh password session and a TOTP confirmation
  within the deployment's bound (`Config.FreshAdminMaximumAge`, at most and
  by default fifteen minutes), with exact Origin, the stored CSRF
  synchronizer and canonical rate.admin. Create and update require exactly
  one Idempotency-Key; deletes refuse one and are repeated until deleted.
  Each request is bound by `RequestIntent` to its admission, which the
  native `Owner` rechecks inside its Work. A stopped delete step answers its
  progress beside the error.
- Require canonical statement values on the wire (a float's shortest
  decimal, no negative zero, UTC RFC 3339 times, canonical addresses,
  sorted duplicate-free string sets), so a same-key retry spelled
  differently is a different request; encode an empty set as `[]`. Refuse
  a delete result without a phase, and document that a delete's 202 means
  repeating the same request.
- Spell float operands in the ECMAScript Number-to-String form of RFC 8785
  (JCS), so integrators' natural serialization is canonical, and carry `set`
  only on string_set values.
