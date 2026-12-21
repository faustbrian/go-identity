package postgres

// Store the schedule on the existing immutable generation/checkpoint owner.
// The ordinary processing due column remains NULL, including for legacy Claim.
const notificationRetrySchemaSQL = `
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='30s';
ALTER TABLE identity.delivery_reconciliation_checkpoints
 ADD COLUMN retry_not_before timestamptz CHECK(isfinite(retry_not_before));
CREATE UNIQUE INDEX identity_delivery_notification_retry ON identity.delivery_reconciliation_checkpoints(deployment,tenant_id,effect_id,generation) WHERE retry_not_before IS NOT NULL;
`
