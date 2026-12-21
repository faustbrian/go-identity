# Selected canonical revoke-one native execution

`MapCommand` now recognizes the explicitly selected
`SessionCommand.CanonicalRevokeOne()` variant. It produces the existing immutable
`identity.Command` feature vocabulary, not a second serialization or fingerprint
engine. Execution additionally requires the original opaque request prepared
by `SessionService.PrepareCanonicalRevokeOne` or its explicit cookie-CSRF
counterpart. Target-only mapping is not caller admission.

## Exact selected intent

The operation/purpose remains `identity.session.revoke-one`. Selection uses the
published `session-revoke-one-canonical` schema, version 1, with the original
required session record binding.

Every existing target-record scalar is generated through the unchanged legacy
`mapRevokeSessionRecord` / `OriginalSessionFields` owner. The final binding and
operation retain the selected canonical schema. One additional field is required:

| Field | Kind | Meaning |
| --- | --- | --- |
| `lifecycle.event-id` | `FeatureText` | The original canonical nonzero `LifecycleEventID`, distinct from the original command ID |

The existing original source version remains `session.version` (`FeatureUint64`),
and the original target remains `session.id` (`FeatureText`). Mapping allocates
no event ID, reads no clock/store and neither refreshes source validity nor
infers authorization. Original record provenance, resolved policy, authority
dimensions, lookup commitment, CSRF, OTP, magic-link, MFA, trusted-device and
credential-continuation fields retain their existing framing.

The shared Kernel command codec owns canonical bytes and keyed fingerprints.
It receives the exact selected schema, binding and every mapped scalar,
including the original event ID. Exact decode/remap retains that complete input;
a changed event ID changes its explicit field and cannot recover the earlier
command under another event. No separate fingerprint or replay owner is added.

## Strict decoding

The dedicated `nativeCanonicalRevokeOne` reconstructs only this target-only
profile. It requires the selected schema and exactly one canonical text event
identity. The original source is decoded through the same bounded closed
`OriginalSessionFromFields` owner, then the selected root constructor rechecks
exact target scope, event/command distinction and representable successor.

Missing, duplicate, wrong-kind, zero or noncanonical event identities deny.
Unknown/partial source fields, caller-admission extensions, foreign scope and
legacy schema cannot turn into a different mode. No source fact is dropped or
silently treated as legacy input. Public command projections remain detached.

## Original caller and sole execution owner

`MapRevokeOneRequest` binds the exact selected target together with all original
caller fields, its unchanged exclusive `caller.valid-until` and any explicit
`caller.csrf-required` marker. The existing bounded `caller.same-target` framing
is retained only when the complete original records are equal. A partial source
or missing deadline cannot select target-only or legacy execution. Raw tokens
and keys never enter this durable intent; cookie custody stays ephemeral in the
existing invocation-private native owner.

Use the existing `NewRevokeOneExecutor` / `ExecuteRevokeOne`, or the existing
`NewCookieRevokeOneExecutor` / `ExecuteRevokeOneWithCSRF` for the selected cookie
request. They preserve configured-reader provenance, original source/deadline,
current policy, exact authority and ordered source/target locks. No admitted
legacy request is converted. Unsupported original authentication profiles still
deny under the existing native admission owner; selection adds no authority.

The configured repository advertises the same owner/operation with the selected
schema. Its strict decoder requires complete caller admission and a plan whose
canonical event ID matches the frozen command. Kernel preparation requires the
explicit `CanonicalSessionRevokedLifecycleContributor` writer capability; a
legacy-only writer fails before reservation. Canonical tenant, actor, session
and correlation IDs must satisfy the published envelope's canonical22 contract.
IDs are not normalized or replaced to fit that contract.

Native apply uses the original session CAS and `session_revocations` journal on
the same coordinator Work. The stored record/version remains unchanged; only
its terminal state changes, and the journal retains the original predecessor
and successor. After audit/outbox waits the selected final check rechecks the
original authority and source deadline without requiring a self-revoked row to
be active again. Errors roll back the original transaction.

Kernel staging projects the actual validated feature receipt and retained
original command into the scalar lifecycle event plus the explicit canonical
`session.revoked.v1` envelope. The existing outbox owner persists it on that same
Work. A successful write is not external consumption or acknowledgement.
Replays and `RecoverRevokeOneCommand` use the existing journal/recovery owner;
historical receipts never renew caller admission or grant execution permission.

## Compatibility and adoption

Legacy command/request framing, default preparation, scalar publication and
native decoder selection stay distinct. No default sign-out or Reference path
selects canonical publication. There is no new SQL mutation, migration, module,
callback, coordinator or storage engine.

Install the existing kernel, authorization, session/revocation, CSRF (for cookie),
audit and outbox histories. Canonical publication additionally needs the public
outbox owner's `CanonicalLifecycleMigrationSource` applied through its existing
migration runner/adapter ledger, including its nontransactional unique-index
step. Missing canonical metadata/index infrastructure denies and rolls back;
there is no scalar fallback or second event allocation.
