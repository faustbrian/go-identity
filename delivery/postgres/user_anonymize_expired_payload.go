package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeExpiredPayloadResult describes only due, expired in-flight
// message ciphertext. It does not report settlement, reconciliation cursor
// removal, or full delivery-consumer acknowledgement.
type UserAnonymizeExpiredPayloadResult struct {
	Erased       int
	DueRemaining bool
	Held         bool
}

// EraseExpiredUncertain erases 1..16 expired message payloads still marked
// submitted or outcome-unknown for an exact admitted, unheld account.
// It leaves state, lease generation and reconciliation evidence intact.
// Install UserAnonymizeExpiredPayloadMigrationSource before enabling it.
// Retry the same admitted scope for remaining due work or unknown commit.
func (s *UserAnonymizePayloadCleaner) EraseExpiredUncertain(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeExpiredPayloadResult, error) {
	result, err := s.erasePayloadBatch(ctx, scope, limit, anonymizePayloadBatchPlan{
		readySQL: expiredPayloadIndexReadySQL, candidatesSQL: expiredPayloadCandidatesSQL, erase: s.eraseExpiredPayload,
	})
	return UserAnonymizeExpiredPayloadResult{Erased: result.erased, DueRemaining: result.more, Held: result.held}, err
}

const expiredPayloadIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.identity_delivery_expired_payload_account')
 AND i.indrelid=pg_catalog.to_regclass('identity.delivery_intents')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

// Use a statement-stable cutoff so PostgreSQL can seek to the due end of the
// index rather than evaluating a volatile clock filter per retained row.
const expiredPayloadCandidatesSQL = `SELECT effect_id,effect_index,binding_aad,envelope_key_id,ciphertext
 FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND identity.delivery_binding_user(binding_aad) COLLATE "C"=$3::identity.directory_id
 AND ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL
 AND state IN ('submitted','outcome-unknown') AND expires_at<=statement_timestamp()
 ORDER BY expires_at,effect_id LIMIT $4::integer FOR UPDATE`

// The existing expiry contract erases the message but keeps an uncertain
// state. Do not update state here: the reconciliation cursor remains usable
// after delivery payload expiry and has its own settlement-time disposition.
const eraseExpiredPayloadSQL = `UPDATE identity.delivery_intents
 SET ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp()
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3
 AND ciphertext IS NOT NULL AND state IN ('submitted','outcome-unknown')
 AND expires_at<=clock_timestamp() RETURNING effect_id`

const clearExpiredPayloadRetrySQL = `UPDATE identity.delivery_processing
 SET next_attempt_at=NULL
 WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3 AND next_attempt_at IS NOT NULL`

func (s *UserAnonymizePayloadCleaner) eraseExpiredPayload(ctx context.Context, tx pgx.Tx, b payloadBinding) error {
	var effect string
	if err := tx.QueryRow(ctx, eraseExpiredPayloadSQL, b.Deployment, string(b.Command.TenantID), b.Intent.EffectID).Scan(&effect); err != nil {
		return attemptFailure(ctx, err)
	}
	if _, err := tx.Exec(ctx, clearExpiredPayloadRetrySQL, b.Deployment, string(b.Command.TenantID), effect); err != nil {
		return attemptFailure(ctx, err)
	}
	return s.audit.stage(ctx, tx, b.Deployment, b, identity.DeliverySecurityPayloadErased)
}
