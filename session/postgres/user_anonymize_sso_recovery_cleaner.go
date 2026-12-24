package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSSORecoverySessionSweepOutcomeUnknown means the primary did not
// acknowledge commit. Retry the original scope without counting this attempt.
var ErrSSORecoverySessionSweepOutcomeUnknown = errors.New("session/postgres: anonymization SSO recovery sweep outcome unknown")

// SSORecoverySessionSweepState describes only recovery-only session records.
type SSORecoverySessionSweepState string

const (
	// SSORecoverySessionsRemaining permits another bounded batch.
	SSORecoverySessionsRemaining SSORecoverySessionSweepState = "remaining"
	// SSORecoverySessionsDrained means no intact recovery-only payload remains.
	SSORecoverySessionsDrained SSORecoverySessionSweepState = "drained"
	// SSORecoverySessionsRetainedUnderHold reveals no history or count.
	SSORecoverySessionsRetainedUnderHold SSORecoverySessionSweepState = "retained-under-hold"
	// SSORecoverySessionsAwaitingCommit preserves an unresolved consume command.
	SSORecoverySessionsAwaitingCommit SSORecoverySessionSweepState = "awaiting-commit"
)

// SSORecoverySessionSweepResult counts acknowledged payloads, not all session
// data. It does not acknowledge the session consumer or terminalize an account.
type SSORecoverySessionSweepResult struct {
	Removed int
	State   SSORecoverySessionSweepState
}

// AnonymizedSSORecoverySessionCleaner borrows the configured primary. It can
// handle concurrent calls and starts no background work.
type AnonymizedSSORecoverySessionCleaner struct {
	repository *Repository
	config     Config
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSSORecoverySessionCleaner selects the frozen session-consumer
// contract. Install the validated disposition and concurrent recipient index
// before use. The worker does not make ordinary sessions or pre-auth eligible.
func NewAnonymizedSSORecoverySessionCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSSORecoverySessionCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_sso_recovery_retention"}
	}
	repo, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSSORecoverySessionCleaner{repository: repo, config: config, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies selected physical storage without reading recovery history.
func (s *AnonymizedSSORecoverySessionCleaner) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_sso_recovery_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireSSORecoverySweepStorage(call, s.repository.pool.Raw(), s.config.Schema)
}

// Sweep erases at most limit (1–32) canonical recovery-only payloads and their
// duplicated origins. It locks at most one extra candidate for lookahead.
// It retains unique claims, digests and any use marker. A current hold returns
// before recovery history access, and unresolved original commands are not erased.
func (s *AnonymizedSSORecoverySessionCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (SSORecoverySessionSweepResult, error) {
	var zero SSORecoverySessionSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_sso_recovery_sweep"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	tx, err := s.repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	work, err := kernel.LockUserAnonymizeSSORecoverySessions(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if work.Held() {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return SSORecoverySessionSweepResult{State: SSORecoverySessionsRetainedUnderHold}, nil
	}
	if err := requireSSORecoverySweepStorage(call, tx, s.config.Schema); err != nil {
		return zero, err
	}
	result, err := s.sweep(call, tx, work, scope, limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSSORecoverySessionSweepOutcomeUnknown
	}
	return result, nil
}

func (s *AnonymizedSSORecoverySessionCleaner) sweep(ctx context.Context, tx pgx.Tx, work kernel.UserAnonymizeSSORecoverySessionWork, scope kernel.UserAnonymizeCascadeScope, limit int) (SSORecoverySessionSweepResult, error) {
	rows, err := tx.Query(ctx, ssoRecoverySweepCandidatesSQL(s.config.Schema), string(scope.TenantID), string(scope.UserID), int32(limit+1)) // #nosec G115 -- Sweep checks the limit to 1..32.
	if err != nil {
		return SSORecoverySessionSweepResult{}, readError(ctx, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return SSORecoverySessionSweepResult{}, readError(ctx, err)
	}
	result := SSORecoverySessionSweepResult{State: SSORecoverySessionsDrained}
	if len(ids) > limit {
		result.State = SSORecoverySessionsRemaining
		ids = ids[:limit]
	}
	for _, id := range ids {
		removed, err := s.dispose(ctx, tx, work, scope, identity.CommandID(id))
		if err != nil {
			return SSORecoverySessionSweepResult{}, err
		}
		if !removed {
			result.State = SSORecoverySessionsAwaitingCommit
			continue
		}
		result.Removed++
	}
	return result, nil
}

func (s *AnonymizedSSORecoverySessionCleaner) dispose(ctx context.Context, tx pgx.Tx, work kernel.UserAnonymizeSSORecoverySessionWork, scope kernel.UserAnonymizeCascadeScope, id identity.CommandID) (bool, error) {
	record, err := ReadSSORecoverySession(ctx, tx, s.config, scope.TenantID, id)
	if err != nil {
		return false, err
	}
	original, err := record.Bindings()
	if err != nil || original.RecipientID != scope.UserID || original.Audience != "identity.sso.enforcement.disable" {
		return false, identity.UnavailableError{}
	}
	match := kernel.UserAnonymizeSSORecoverySessionMatch{OrganizationID: original.OrganizationID, ConsumeCommandID: original.ConsumeCommandID,
		SessionID: original.SessionID, PreAuthID: original.PreAuthID, CapabilityID: original.CapabilityID,
		PolicyVersion: original.PolicyVersion, CapabilityExpiresAt: original.CapabilityExpiresAt}
	err = work.RequireCommittedConsume(ctx, match)
	var pending identity.InProgressError
	if errors.As(err, &pending) && pending.CommandID == match.ConsumeCommandID {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	canonical, err := encodeSSORecoverySession(record)
	if err != nil {
		return false, identity.UnavailableError{}
	}
	digest := sha256.Sum256(canonical)
	clear(canonical)
	tag, err := tx.Exec(ctx, ssoRecoverySweepDisposeSQL(s.config.Schema), string(scope.TenantID), string(scope.UserID), string(id),
		string(original.ConsumeCommandID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), digest[:])
	if err != nil {
		return false, readError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return false, identity.ConflictError{}
	}
	return true, nil
}

func requireSSORecoverySweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema string) error {
	return requireScopedSnapshotSweepStorage(ctx, reader, schema, "sso_recovery_sessions", "sso_recovery_sessions_recipient_order", "sso_recovery_sessions_record_disposition", "(record IS NOT NULL)", true)
}

func ssoRecoverySweepCandidatesSQL(schema string) string {
	return `SELECT session_id FROM ` + pgx.Identifier{schema, "sso_recovery_sessions"}.Sanitize() + `
 WHERE tenant_id=$1 AND recipient_id BETWEEN $2 AND $2 AND record IS NOT NULL ORDER BY recipient_id,session_id LIMIT $3::integer FOR UPDATE`
}

func ssoRecoverySweepDisposeSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema, "sso_recovery_sessions"}.Sanitize() + `
 SET record=NULL,origin=NULL,disposal_cascade_id=$5,disposal_generation=$6::text::numeric,disposal_record_sha256=$7
 WHERE tenant_id=$1 AND recipient_id=$2 AND session_id=$3 AND consume_command_id=$4 AND record IS NOT NULL AND origin IS NOT NULL`
}
