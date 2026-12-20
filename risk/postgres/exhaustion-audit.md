# Audit a recorded exhausted window

This opt-in profile attaches the canonical
`identity.risk_valkey.exhaust_window` security audit to the existing
`VelocityJournal.RecordResult` pending-to-committed declaration transaction.
It records a complete declared snapshot strictly exceeding the command's
original limit. Limit N permits N attempts: equality is not exhaustion.

## Native receipt and subject

Use the genuine `VelocityAttempt` returned by this journal's acknowledged
`RecordAttempt`, its exact original `risk.CounterResult`, and trusted
`VelocityExhaustionAuditInput`. Call `PrepareExhaustionAudit` once and retain
the resulting immutable intent. Then call `RecordExhaustionAudited` with that
same intent on every retry. The existing journal and audit schemas must be
installed on the same primary; no new migration is needed.

The original counter command's service-generated attempt must use the canonical
internal ID form. It supplies both audit command and `risk_velocity_attempt`
subject identity. Callers cannot supply a different subject or a replacement
command. Noncanonical attempts fail closed. Canonical parsing does not prove
provenance: the trusted service must not use a caller's raw idempotency key as
the original attempt. This subject is the
existing native journal attempt, not a pre-auth transaction, challenge, user,
identifier digest or fabricated boot epoch.

Anonymous counter dimensions do not become audit fields. The event retains
only opaque tenant/attempt/worker/correlation, original policy and command
attribution, protected retention and redacted changes. It accepts no address,
identifier, native key/digest, count, window, provider data or free-form reason.
Formatting is redacted and serialization is rejected. EventID is identity
metadata only, not a commit receipt or dispatch permission.

## Atomicity and retry

Only a complete committed result with at least one original count greater than
the bound limit is eligible. Unknown, not-committed, incomplete, cross-command,
foreign-owner, wrong-receipt or unauthenticated history fails closed. Native
policy, dimensions, aliases, original fingerprint, exact result and journal
seal are rechecked through the unchanged owning transaction.

New terminal state requires the newly accepted canonical audit. Existing exact
terminal history requires its original byte-identical duplicate. A freshly
prepared event cannot reconcile an already-recorded result, including one
recorded through ordinary unaudited `RecordResult`. Audit failure rolls back
the terminal outcome and snapshot writes. Native failure after staging rolls
back the audit too.

`UnknownCommitError` retains the original native command identity and exposes
no success or retry-of-Valkey permission. Reconcile only the retained original
intent. `ReadResult` independently reads authenticated historical truth; exact
replay does not renew or mutate counts, windows, timestamps or command custody.
There is no serialized intent-restoration service or second command journal.

This is a historical declaration audit, not a claim that the external native
store actually performed a mutation or that an old window is still current.
An old valid declaration is not new allowance. Ordinary `RecordResult`, owned
journal composition, previous replay/publication profiles and lifecycle
delivery retain their defaults. No epoch, retirement, replay-complete or other
lifecycle action is invented.
