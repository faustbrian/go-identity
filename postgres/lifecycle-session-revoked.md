# Selected native session-revoked staging

`CanonicalSessionRevokeOneRegistration()` selects the published
`session.CanonicalRevokeOneOperation()` contract without reversing the
session-to-Kernel dependency:

| Field | Exact value |
| --- | --- |
| Owner | `identity/session` |
| Operation / purpose | `identity.session.revoke-one` |
| Schema | `session-revoke-one-canonical`, version 1 |
| Contributor | `identity/session/postgres`, `identity.session.store`, version 1 |
| Subject | `session`, the original binding's `RecordID` |
| Audit | One `identity.session.revoke` event |
| Lifecycle | `session.revoked.v1`, index zero |

The selected native mapper retains the complete original source in the
existing command-intent owner. Kernel reads only `lifecycle.event-id`
(`FeatureText`), `session.id` (`FeatureText`) and `session.version`
(`FeatureUint64`) from that unchanged projection. The original source ID must
equal `RecordID`; its positive version must equal the declared predecessor.
The journal successor must be exactly predecessor plus one. Neither the
original session payload nor its validity/freshness is rewritten or renewed.
The native owner still validates every source field, current authority and
the original source-lifetime policy in Apply and its final check.

The existing command fingerprint includes the original event field. A changed
event ID is different intent, not replay of the retained command. Missing,
foreign or command-aliased event IDs are rejected. The envelope's tenant,
session, actor and correlation IDs must satisfy the published canonical
22-character ID profile before native mutation; legacy directory strings do
not acquire a second representation implicitly.

Direct preparation requires the exact outbox capability
`CanonicalSessionRevokedLifecycleSchema() identity.LifecycleEventSchemaV1`,
returning `identity.LifecycleSessionRevokedV1`, through the existing
`LifecycleContributor` phase. Legacy-only and wrong-schema contributors are
rejected. The selected native phase must also implement the existing
`FeatureCommitContributor`; this does not add another transaction or emitter.
This bounded profile does not select capability, issuance, delivery, risk,
counter, CAPTCHA or OTP phases.

After the coordinator validates the actual native receipt, `Work.StageLifecycle`
projects that exact receipt and retained command into the canonical root arm.
The scalar transport-effect ID, event, effective user, predecessor/successor and
primary occurrence time remain unchanged beside the optional envelope. The
envelope carries the distinct original canonical event ID and aggregate
successor, never an incremented copy of the stored source session payload.
Missing or conflicting evidence poisons Work. Staging is neither commit nor a
consumer acknowledgement.

The module pins the published root envelope revision
`v0.0.0-20261221032134-7c09a60cf35c` normally, without a workspace replacement.
The selected session command is public at `042e887efa836e1cca1a14bbeaa1d8222aa230e1`.
The native session adapter and outbox adapter must consume a published Kernel
revision containing this capability before composed execution is enabled.
Synthetic Work and codec tests do not establish native session mutation,
PostgreSQL atomicity, source authentication or end-to-end delivery.
