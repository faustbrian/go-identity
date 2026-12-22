# Select native epoch withdrawal

Set `VelocityPublicationLifecycleConfiguration.UnavailableLifecycle` to `true`
on the existing canonical-publication selection before composing the StoreSet.
It uses the same trusted worker and policy IDs. Nil selection or false keeps
the plain acquisition, which emits no withdrawal.

Install, in order, the audit, outbox, `identity_outbox` and
`VelocityPublicationLifecycleMigrationNamespace` histories, then
`stores.VelocityUnavailableLifecycleMigrationSource()` with the existing native
runner in `VelocityUnavailableLifecycleMigrationNamespace`. It adds Reference
versions 1017 (withdrawal head columns with a NOT VALID constraint) and 1018
(its validation) in their own ledger, after publication 1012..1014 and replay
completion 1015..1016; no reserved version is reused.

Recovery readiness then also requires the canonical outbox's retained
event-ID index to be present, unique, valid and ready, so a withdrawal never
fails mid-acquisition for a missing index.

Call `RecoverVelocity` normally. Every acquisition uses the retiring
acquisition. When it retires the previous epoch, or a same-epoch takeover
clears its publication, and that epoch's lifecycle head is an unwithdrawn
publication, the acquisition transaction stages one
`risk_valkey.epoch_unavailable.v1` through the canonical outbox contributor and
the protected `identity.risk_valkey.retire_epoch` audit with the same command,
worker and correlation. The event has no reason field; join it to its cause
through the command ID. A later publication of the same epoch supersedes an
earlier withdrawal. Renew never emits.

The coupling is fail closed. An outbox or audit failure refuses the
acquisition: the previous epoch stays as it was (a healthy epoch stays
healthy), and recovery returns no store. To restore availability during an
outbox outage, set `UnavailableLifecycle` back to false and keep
`RetainUnavailableLifecycleHistory: true`; acquisitions then retire epochs
without a withdrawal, and that missing event is accepted.

Plain invalidation is the same accepted fallback. The Reference never
invalidates a healthy epoch. A native owner that calls `InvalidateHealthy`
rather than `InvalidateHealthyLifecycle` withdraws eligibility without an
event; the retiring acquisition later withdraws that still-published head
once when it retires the epoch.
