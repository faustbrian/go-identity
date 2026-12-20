# Audit one acknowledged replay effect

This opt-in profile attaches `identity.risk_valkey.replay` to the existing
`VelocityRecovery.RecordApplied` transaction. It describes durable primary
acknowledgement of one original terminal journal effect, not whole-replay
completion or proof that a native counter store is currently healthy.

## Composition

Install the existing applied-progress migration and `audit/postgres` schema on
the same primary. Obtain the original primary lease, its exact owned lease and
the configured native owner's acknowledgement through the existing recovery
graph. No application callback can replace that custody.

Prepare one `VelocityReplayAudit` with `PrepareReplayAudit`, supplying those
original values and trusted `VelocityReplayAuditInput`. Its tenant, epoch and
policy version come from the native owner, not request data. Use a distinct
service command ID for each original terminal replay effect. Keep the returned
intent and call `RecordAppliedAudited` with that exact value on every retry.

The immutable canonical event and original native acknowledgement remain
paired. The audit contains only safe epoch/tenant, worker, command/correlation
and policy attribution. It contains no journal positions, keyed digests, native
keys, counters, tokens or provider diagnostics. Formatting is redacted;
serialization is rejected. `EventID` is identity metadata, not proof of commit.

## Outcomes and retry

New applied progress requires a newly accepted audit record in the same native
transaction. Existing progress accepts only the original byte-identical audit
duplicate. A freshly prepared event cannot reconcile an already-applied effect,
including an effect previously acknowledged through ordinary `RecordApplied`.

Audit failure leaves applied progress unchanged. Failure of the native progress
write after audit staging rolls back that record too. An ambiguous commit
returns `UnknownCommitError` bound to the original service command, not success
or native resend permission. Reconcile only the retained original intent;
`ResumeApplied` independently recovers acknowledged progress. This API does not
provide serialized intent restoration or a second durable command journal.

The exact original journal history, native ownership, generation, lease and
record ordering are reauthenticated before acknowledgement. Expired, foreign,
altered or stale custody fails closed. Matching replay does not refresh expiry,
change the native epoch, mutate original terminal history or grant admission.
Ordinary `RecordApplied` keeps its existing unaudited default.

## Separate lifecycle dependency

`risk_valkey.replay_completed.v1` is a distinct lifecycle catalog event, owned
by the existing recovery composition only when the whole replay is complete.
Its exact canonical lifecycle schema/dispatcher attachment remains separate.
A per-record security audit is not that envelope and cannot attest publication,
complete recovery coverage or healthy admission. No new Valkey mutation,
recovery journal, lifecycle arm or verification framework is introduced.
