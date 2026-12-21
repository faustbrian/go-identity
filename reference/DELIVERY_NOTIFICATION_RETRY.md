# Optional ordinary notification reconciliation retry

This opt-in retains the native delivery PostgreSQL owner's existing receipt,
reconciliation and explicit resubmission semantics. There is no additional
provider, callback, sender, HTTP operation or automatic retry entry point in
Reference. `DeliveryConfiguration.Enqueue` and `DeliveryConfiguration.Templates`
still construct that same owner. Reference workers still use the same native
worker constructor and graph-wide concurrency ceiling.

Choose a retained, static, user-bound plain-text notification template (not a
credential delivery template). In the existing `Enqueue.Reconciliation.Providers`
entry for its tenant and retained provider version, set the native
`NotificationRetry` profile to the exact template ID/version and the provider
idempotency contract already used by the original `WorkerConfig`. Keep other
reconciliation-only providers' `NotificationRetry` fields nil. The native owner
validates the template and configuration and authenticates observations using
its existing provider query seam. Native receipt tracking and authenticated
receipt configuration retain their existing selection rules.

The selected Reference migration history adds delivery/PostgreSQL's exact
`NotificationRetryVersion` migration at shared version 1419. It follows already
selected authority/session histories rather than inserting a migration before
an applied step. Install it through the existing migration Check/Plan/Apply
flow for `identity/delivery/postgres`; it is also in `StoreSet.MigrationSource()`.
Prior shared entries retain their checksums and ordering. The default profile
and the reconciliation-only profile do not include 1419. Keep the existing
shared profile fixed when upgrading; older shared allocations that were never
installed cannot be added retroactively behind the new suffix. In particular,
choose the existing shared session history before enabling this later suffix.

Upgrade the reconciliation, receipt and explicit resubmission owners together
before enabling the selection. Install its migration before starting selected
owners; do not roll those owners back or use mixed versions against selected
intents or retained original command results. Keep the exact template, policy
and provider idempotency contract available for the retry lifetime. Old ordinary
workers do not dispatch the special retry-wait rows, but old reconciliation,
receipt and explicit resubmit owners cannot preserve all of the new result and
generation fences.

An authenticated, complete no-success observation may settle a retained unknown
generation to an explicit retry wait only if the native policy and eligibility
checks permit it. This is observation evidence, not permission to send. Ordinary
worker claims cannot dispatch that wait; the existing native explicit Resubmit
operation checks current authorization, the retained original provider contract
and the due instant before it can acquire another claim. Other observations,
transport uncertainty, cancellation and expiry retain the native rules. This
selection does not activate any delivering system. Reference exposes a separately
scheduled [explicit notification worker](delivery_notification_processing.md)
that delegates selected processing to the same retained native worker; ordinary
processing still does not dispatch these waits. See the [native owner contract](../delivery/postgres/README.md#opt-in-provider-reconciliation)
for the complete query, receipt, retry and recovery requirements.
