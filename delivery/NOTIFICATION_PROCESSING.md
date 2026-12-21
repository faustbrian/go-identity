# Explicit ordinary notification processing

`Worker.ProcessNotification` is an opt-in consumer of an owned
`NotificationQueue`. `NotificationRequest` names one intent and its already
reconciled generation. It is not a claim, an authorization or permission to
retry an unknown effect. An unsupported queue returns `ErrForbidden`.

The owned queue must select the original ordinary notification profile and
provider idempotency contract, verify its immutable reconciled retry-wait
checkpoint, enforce current policy and wait for the retained due instant before
acquiring the next generation. Credential-bearing purposes are unsupported.
The original payload, expiry and provider key remain unchanged.

Selected and ordinary processing on the same retained worker share capacity
before leasing, the same bounded Sender invocation and the same generation-fenced
Complete owner. Caller cancellation and lease expiry cannot extend invocation;
post-invocation evidence is completed synchronously under the existing additional
bounded bookkeeping budget. Unknown completion remains unknown, even when the
Sender returned acceptance. There is no background retry or scheduler.

The native PostgreSQL worker exposes this operation directly. Its existing
`Resubmit` transaction verifies the selected profile and immutable checkpoint
before any writes, without sweeping unrelated work. It rejects missing
selection, unknown effects and stale generations. Ordinary `ProcessOne`, manual
`Resubmit`, reconciliation, attempt ceilings and cancellation ownership are
unchanged. Retain the same worker across calls; constructing a worker per call
would discard its shared capacity ceiling.

Synthetic queue tests exercise the core handshake and shared limits. The native
disposable PostgreSQL consumer test exercises the selected ordinary notice from
no-success reconciliation through one fake Sender acceptance and durable
completion. Neither establishes delivery to an external provider or recipient.
