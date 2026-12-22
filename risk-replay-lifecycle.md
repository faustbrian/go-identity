# Risk velocity replay-completion lifecycle contract

`LifecycleRiskReplayCompletedV1` is the catalog
`risk_valkey.replay_completed.v1` event on the opaque `risk_velocity_replay`
aggregate. It records that one recovery lease generation replayed the primary
velocity journal to its closed cut. Only a service actor is admitted, and the
payload is the schema-fixed `replay_completed=true` marker alone: the cut,
journal positions, counters, digest-key references and evidence stay in the
native owner.

The aggregate ID is the boot epoch, and the aggregate version is the recovery
lease generation that closed the cut. Generations are positive but
non-contiguous: a renewal or takeover that closes no cut emits nothing, so a
missing version is not a lost event. There is therefore no `before_version`.

Consumers:

- deduplicate by `event_id`, or by `(tenant, aggregate_id, version)`;
- order one aggregate by strictly increasing version, and never infer missing
  events from gaps;
- treat the event as history only. It is not current health, a native
  publication, an activated epoch or permission to admit a velocity debit.
  Current eligibility comes only from the native recovery owner.

Known foreign union markers fail at every minor version, and every other arm
rejects `replay_completed`. Unknown payload keys fail at minor 0; bounded
unknown future minor fields retain their original bytes.
