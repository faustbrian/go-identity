# Committed anonymous upgrade notification

Select the existing `Anonymous.Upgrade` owner and retain the original upgrade's
two command queries, both original credentials/CSRF synchronizers and trusted
ingress. Obtain the initialized tenant's `features.Anonymous()` handle, then
explicitly call `NotifyUpgrade(ctx, originalRecovery, hook)`. Leaving this call
out preserves ordinary upgrade and recovery behavior. No configuration flag,
HTTP endpoint, scheduler or additional migration is required.

The graph retains the entire call, including the callback, under its existing
bounded lifetime. The selected native `RecoverUpgrade` owner authenticates the
original possession and exact committed commands before the public anonymous
notifier constructs `UpgradeRecord`. The callback receives only the committed
source/target mapping and its original final command, not a session or proof.
It runs outside identity transactions and locks and must honor its context.

Your callback must durably apply its application effect once per
`(record.TenantID, record.CommandID)`, recording the key with the effect in its
own transaction. Concurrent attempts can carry the same key. The graph adds no
delivery ledger, event identity, transfer authority or exactly-once callback
guarantee.

`UpgradeNotificationResult.Outcome` describes the durable upgrade; `Notified`
describes this callback acknowledgement. If the callback fails after applying,
the result stays committed and the error is redacted as `ErrUpgradeHook`. Retry
`NotifyUpgrade` with the original custody, never the successful `Upgrade`.
Denied, unknown and mismatched recovery never invoke the callback. Notification
cannot reexecute upgrade or reveal a replacement credential.

See the compilable [consumer example](anonymous_notification_example_test.go).
`TestReferencePostgresAnonymousCommittedUpgradeNotification` exercises actual
Reference recovery, failure after application effect, same-mapping retry and
scope/possession denial inside the existing native PostgreSQL browser journey.
That journey also checks unchanged upgrade effects and permanent-session use.
