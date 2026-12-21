# Explicit ordinary notification worker

`WorkerSet.ProcessDeliveryNotification(ctx, index, request)` delegates one exact
selected ordinary notification to the existing native worker. `index` is the
same fixed worker position passed to `ComposeWorkers`, not a new provider
selection. `request` is a `delivery.NotificationRequest` containing the retained
original intent ID and reconciled attempt generation.

First select the existing [ordinary notification retry profile](DELIVERY_NOTIFICATION_RETRY.md)
and its native migration 1419 through the normal graph composition/startup flow.
Keep the original static template, policy and provider idempotency contract for
the retained message lifetime. An authenticated native no-success observation
must already have settled that same generation into its selected retry wait.

Call the explicit worker operation only for that retained selection. The native
owner rechecks current authority, exact profile, generation, current retry-wait
state and its persisted due instant. Before due it returns no claim; unknown
effects, other purposes, missing selection and stale generations cannot use this
operation. The original provider key, content, expiry and retry ceiling remain
native-owned. Keep the same `WorkerSet` so all calls retain its capacity ceiling.

Both worker entry points enter the same ready/live graph and acquire its shared
delivery capacity before any native lease. Copies retain the same workers and
graph slots. Cancellation, graph shutdown, Sender deadline and bounded native
completion preserve their existing owners. No scheduling loop, provider callback,
HTTP endpoint, arbitrary claim input or alternative retry authority is added.
`ProcessDeliveryOne` continues to exclude specially selected retry-wait work.

Return values and errors are the native processing result, without interpreting
acceptance as delivery or using an unknown completion as retry permission.
Startup and closed-graph errors retain the ordinary worker entry semantics.

Reference's offline tests prove graph guards, shared capacity, cleanup and native
selection/startup forwarding without provider or database calls. The native
owner's separate disposable PostgreSQL test proves the ordinary notification
reconciliation/fake-Sender/completion sequence. The offline Reference tests do
not establish live graph startup, provider interoperability or recipient delivery.
