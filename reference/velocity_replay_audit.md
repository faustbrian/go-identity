# Select native recovery replay auditing

Set `VelocityPublicationLifecycleConfiguration.ReplayAudit` to `true` on the
existing canonical-publication selection before composing the StoreSet. It uses
the same trusted deployment worker/policy IDs and canonical tenant allowlist.
Nil selection or false keeps existing publication-only/legacy replay behavior.
The immutable copied selection cannot be changed by later configuration writes.

Install the existing selected native, audit and canonical outbox histories. No
new migration or ledger is introduced. Existing recovery readiness must pass
before acquisition/fencing. This selector adds no HTTP route, caller callback,
actor source, journal, progress authority or healthy fallback.

Call `RecoverVelocity` normally. For each authenticated original terminal record,
the actual configured TLS native owner restores that exact original state and
returns its genuine acknowledgement. The primary then prepares
`identity.risk_valkey.replay` and records it through `RecordAppliedAudited`, using
its original applied-progress transaction and audit TxWriter. The event is
attributed to the actual current epoch and configured service worker, not raw
counter subject data. It records per-record progress, not replay completion or
healthy admission. Publication/confirmation/activation remain separate owners.

An audit failure rolls back that record's durable progress. Recovery returns no
store and does not continue to publication or activation. It never silently
falls back to unaudited progress or resends on error. Existing native commit
ambiguity, lease expiry and explicit recovery ownership still apply; do not
invent a replacement command or bypass the live lease after an uncertain result.

The dedicated real PostgreSQL/TLS consumer seeds only historical empty-cut age,
creates genuine native counter history, then recovers it into a new owned epoch.
It checks the actual canonical replay audit, restored original count/time/window,
original terminal replay without another debit, next count2, and audit rejection
without applied progress, event, publication or admission. No natural-hour warmup,
other topology, lifecycle-completion, W3 or whole-unit W2 claim follows.
