# Recover a durable admission result

`DurableCounterStore.Recover(ctx, originalCommand)` resolves the original
PostgreSQL admission result without attempting a mutation. Keep the opaque
`risk.CounterCommand` produced by the configured `risk.CounterCoordinator`;
do not manufacture a replacement command or use request fields as authority.

```go
original, err := coordinator.Prepare(scope, subject, risk.BeforeCredential)
if err != nil {
	return err
}
// Submit original once through the configured coordinator. If its result is
// unavailable, retain original rather than preparing another attempt.
evaluation, err := coordinator.Mutate(ctx, original)
if err != nil {
	return err
}
if evaluation.Outcome == risk.CounterUnknown {
	result, err := store.Recover(ctx, original)
	if err != nil {
		return err // Still unknown: this is not permission to resend.
	}
	_, snapshot, err := result.Declaration(original)
	if err != nil {
		return err
	}
	_ = snapshot // Historical charge, not permission to perform the action.
}
```

Recovery uses the existing durable admission tables and selected primary pool.
It takes one repeatable-read, read-only snapshot of the stable namespace/tenant
custody, complete authoritative key history and authenticated original result.
It samples no application or database clock, updates no counter, registers no
key and does not change observation or window timestamps. Recreated stores
with the same policy and key custody can recover unchanged original commands.
Exhausted admission capacity does not prevent that historical read.

Both allowed and denied attempts retain their original committed charge. A
`CounterCommitted` result therefore does not mean the risk decision was allow.
Freshness, policy evaluation and permission to execute remain with their
existing owners. Expired original snapshots never become fresh through recovery.

Missing results, changed original dimensions, changed replay custody, incomplete
or changed authoritative key history, corrupt results and unavailable primary
state return no result. Missing history is unknown, not proof of noncommit.
Recovery does not add migration requirements, repair history, reconstruct old
key configurations or infer current allowance. Retain the same selected policy
value and complete digest-key configuration as the original command.
