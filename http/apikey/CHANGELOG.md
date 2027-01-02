# Changelog

## Unreleased

- The API key response guard also hooks `FlushError`, so a flush through
  `http.ResponseController` behind a writer with `FlushError` but no
  `http.Flusher` no longer commits planted credential headers.

- Every route, verification included, answers an exact retry of a command
  whose evidence was purged after its retry horizon
  (`apikey.ErrRetryHorizonExpired`) with a final `410`
  `retry_horizon_expired` instead of a retryable `503`. The update route
  keeps the committed receipt and recovery binding on it, and the published
  OpenAPI documents of every such route declare it.

- Explicitly select USER creation metadata on the existing keyed create route.
  Preserve omitted versus empty metadata, current native owner authority and
  original reveal-once custody. Organization metadata keeps its independent
  selection, and default request and response schemas remain unchanged.

- Describe administrator deletion as a native server-selected USER profile,
  including explicit imported-legacy composition, without changing its request,
  strict bearer authority or handler defaults.

- Explicitly select organization creation metadata with the existing keyed
  create route. Bound and validate fields before authority, retain original
  metadata/reveal custody and leave absent/default USER wire unchanged.

- Opt into strict-bearer quota capacity reduction separately from ordinary
  Update. Keep original key/CAS admission and return safe historical quota only.

- Select explicit administrator-to-user single-key revocation independently,
  preserving strict bearer custody, original keyed intent and safe receipts.

- Opt in to separately selected administrator metadata Get/List with mandatory
  userID targets and strict bearer custody. Self/organization routes stay unchanged.

- Add bounded flat metadata replacement to the existing keyed update. Omission
  preserves fields, an explicit empty object clears them, and exact replay
  preserves the original safe snapshot without changing credential authority.

- Opt in to standalone modern unlimited API-key verification over HTTP with
  canonical authentication admission and one native attempt. Return only safe
  principal or exact uncertain-attempt metadata; no sessions or secret output.

- Offer explicit API-key authentication for selected HTTP requests without
  adding a route, issuing a session, or changing API-key management.

- Match selected API-key routes to Authentication v3 session assurance. Request
  bearer parsing, proof freshness and route selection are unchanged.

- Add independently selected keyed strict-bearer Update for exact name and
  permission replacement. Native current self/organization authority and fresh
  proof remain mandatory; expansion and credential/owner/expiry edits deny.
  Committed metadata preserves selected absent legacy expiry, with original
  replay/unknown recovery and no secret generation or disclosure.

- Add independently selected strict-bearer metadata Get/List with exact self or
  optional organization ownership, bounded live-view pagination and safe stored
  modern/legacy/terminal record projections. Reads require current native
  authority and shared safe-rate admission, not mutation ports or fresh action
  proofs. Bodies and idempotency keys are forbidden; no key secret, digest,
  principal, verification/debit or partial failed page is exposed.

- Add an explicitly selected organization-owned create profile and typed native
  port, retaining the human manager as actor. Rotation/revocation can project
  selected native organization outcomes without fabricating user ownership.
  Owner input and schema stay absent by default; original keyed rate admission,
  reveal-once response custody and unknown recovery remain unchanged. Supply
  profile-scoped native mutation ports so user-only HTTP cannot act on org keys.

- Add explicitly selected strict-bearer modern API-key creation, rotation and
  revocation routes using original-key native workflows, shared secret-rate
  admission, closed bounded JSON and reveal-once committed response custody.
  Disabled features expose no route or OpenAPI operation. Native organization,
  legacy, quota, cache and API-key-session profiles are not selected.
