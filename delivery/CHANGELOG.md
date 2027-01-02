# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Error text changes to the v1 identities; code that matches or snapshots
  the old text must update, and `errors.Is` is unchanged:
  `delivery: conflict` to `identity/delivery:conflict`, `delivery: forbidden`
  to `identity/delivery:forbidden`, `delivery: invalid input` to
  `identity/delivery:invalid-input`, `delivery: not found` to
  `identity/delivery:not-found`, `delivery: outcome unknown` to
  `identity/delivery:outcome-unknown` (also `OutcomeUnknownError`), and
  `delivery: unavailable` to `identity/delivery:unavailable`.

- Add `CaptureSender.Captured`, returning each captured attempt with the UTC
  instant Send retained it, so test helpers can report capture time.

- Add opt-in `Worker.ProcessNotification` for an exact reconciled ordinary
  notification through an owned selected queue, sharing ordinary worker
  capacity, bounded Sender invocation and generation-fenced completion.

- Preserve authenticated delivery purpose in capture and clear only selected
  OTP messages from test-owned capture without removing unrelated messages.

- Adopt authorization v3 and the matching identity kernel. Callers providing
  authorization scopes must use the v3 types; delivery behavior is unchanged.

### Added

- Exact version/channel template locale availability through the immutable
  renderer, returning sorted caller-owned metadata without rendering or locale
  negotiation. Missing profiles return `ErrNotFound`.

- Explicit command-bound Queue composition: owned adapters authorize and resolve
  recipients before rendering, carry original mutation/status/step fences and
  signed callback evidence, and validate retained worker policy. Legacy capture
  continues to render before admission and rejects authenticated scopes. Unknown
  admission preserves an observed original command rather than inventing one.
  Public request validation supports recipient-free bound input. Proven expired
  non-admissions retain `ErrExpired` and `CommitNotCommitted` through the service.

- Public bounded worker composition using the durable Queue subset. It shares
  the service's claim/send/complete policy and concurrency ceiling without
  requiring unrelated admission operations. Authorization denial is preserved
  as `ErrForbidden`; production still rejects missing/capture collaborators.

- Reconciliation accepts an empty initial provider cursor without inventing
  provider-specific progress. Nonempty cursors retain their ASCII/size bounds;
  empty cursors do not reset durable fences or authorize resubmission.

- Bounded provider outcome-query execution for reconciliation: original provider
  identity and generation binding, synchronous concurrency/deadline limits,
  redacted cursors and attributable-only observations. Query failures never
  fabricate timestamps or admit retries; durable checkpointing remains pending.

- Monotonic receipt/reconciliation decision policy for owned adapters, with
  bounded receipt validation, exact generation fences, ordered observations,
  terminal-conflict denial and required ciphertext erasure on terminal replay.
  Decisions do not authenticate providers, persist events or authorize retries.

- Explicit tenant-bound test capture Sender with bounded cloned payload memory,
  caller-owned snapshots and idempotent cleanup. It never claims real provider
  delivery or implements a queue, and production composition rejects it.

- Public bounded delivery service with pre-admission template rendering, copied
  message ownership, root command identity, unknown-command recovery, redacted
  status, local/remote cancellation distinctions, normalized receipt/query
  boundaries and explicit one-attempt processing. Production configuration
  rejects missing/capture collaborators; the owned durable adapter remains
  in development and backend declarations are not durability proofs.

- Immutable public completion policy for owned durable adapters, using the
  same generation/retry/expiry rules as the core without a duplicate policy
  engine. Construction copies caller-owned policy; decisions honor cancellation
  and convey no queue authority or durable commit proof.

- Core one-attempt claim/send/complete execution with capacity before leasing,
  tenant/generation binding, lease-bounded sends, non-invocation evidence and
  bounded cancellation-independent outcome bookkeeping. Completion ambiguity
  retains the stable intent handle and never automatically resubmits. Durable
  service construction, admission and adapters remain in development.

- Queue completion policy with generation checks, attributable-only retries,
  bounded full jitter, provider throttling floors and expiry/cancellation/
  exhaustion decisions. Unknown outcomes never become automatic retries;
  expired bearer payloads are erased without claiming the provider failed.
  Durable transactional application remains in development.

- Typed rendered attempts/provider outcomes and bounded synchronous sender
  execution with expiry, deadline, concurrency and ambiguous-outcome handling.
  Provider callbacks do not retry or own workflow/queue policy. Durable service
  admission and queue orchestration remain in development.

- Stable `ErrSerializationForbidden` for sensitive JSON/text refusal, including
  Go1.27 JSON error wrappers. This replaces the earlier experimental
  `errors.ErrUnsupported` classification; content remains unavailable.

- Email HTML fragments with escaped text/attributes, whole-URL origin binding,
  canonical HTML5 tokens and a non-active element/attribute profile. SMS remains
  plain text; scripts, CSS, events and ambiguous contexts fail closed.

- Immutable versioned plain-text templates with exact typed variable schemas,
  ordered channel/locale selection, explicit HTTPS origins, header-injection
  denial and bounded output. HTML and durable delivery remain in development.

- Bounded email/SMS message and recipient validation with explicit template
  version, caller-negotiated locale chain and closed tagged variables.
  Formatting/logging are redacted and implicit serialization is refused.
  Validation is not recipient ownership, origin authorization, queue admission
  or delivery evidence. Rendering and durable orchestration remain in development.
