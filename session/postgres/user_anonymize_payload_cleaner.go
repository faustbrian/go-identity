package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSessionPayloadSweepOutcomeUnknown means the primary did not acknowledge
// whether the bounded removal committed. Retry the same admitted scope; a
// removed payload cannot be removed twice and its digest remains terminal.
var ErrSessionPayloadSweepOutcomeUnknown = errors.New("session/postgres: anonymization payload sweep outcome unknown")

// SessionPayloadSweepState describes only prunable session payloads. None of
// its states acknowledges every retained artifact of the session consumer.
type SessionPayloadSweepState string

const (
	// SessionPayloadsRemaining means another bounded sweep can be attempted.
	SessionPayloadsRemaining SessionPayloadSweepState = "remaining"
	// SessionPayloadsDrained means no prunable session payload remained at
	// the locked primary observation. Command evidence is outside this count.
	SessionPayloadsDrained SessionPayloadSweepState = "drained"
	// SessionPayloadsRetainedUnderHold means no payload was changed. The
	// number of payloads is intentionally not observed under the hold.
	SessionPayloadsRetainedUnderHold SessionPayloadSweepState = "retained-under-hold"
)

// SessionPayloadSweepResult reports an acknowledged batch, not a lifecycle
// acknowledgement. Removed counts only payloads deleted by this call.
type SessionPayloadSweepResult struct {
	Removed int
	State   SessionPayloadSweepState
}

// AnonymizedSessionPayloadCleaner is the explicitly selected native payload
// worker for the identity/session consumer. It borrows the primary pool,
// owns no background work, and is safe for concurrent calls.
type AnonymizedSessionPayloadCleaner struct {
	repository *Repository
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSessionPayloadCleaner opts the selected retention revision into
// removing prunable payloads (and their label and transfer-link dependants)
// only while the subject is not under legal hold. The contract and retention
// revision must match the admitted cascade. Apply native session rotation and
// anonymization histories before use. This leaves families, retired digests,
// retained rotation/update command records, and account memberships intact.
func NewAnonymizedSessionPayloadCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionPolicyVersion uint64) (*AnonymizedSessionPayloadCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionPolicyVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_retention"}
	}
	repo, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionPayloadCleaner{repository: repo, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionPolicyVersion,
	}}, nil
}

// Sweep removes at most limit (1–32) directly owned payloads in one bounded
// transaction. Scope is trusted worker dispatch, not a public request. No
// session cache, acknowledgement or terminal user state is changed. Following
// an uncertain commit or a remaining result, repeat the same scope rather
// than reporting deletion from an unacknowledged count. Installed optional
// bearer lookup payloads share this cap; immutable effect commitments remain.
func (s *AnonymizedSessionPayloadCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (SessionPayloadSweepResult, error) {
	var zero SessionPayloadSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_sweep"}
	}
	r := s.repository
	call, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	tx, err := r.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return SessionPayloadSweepResult{State: SessionPayloadsRetainedUnderHold}, nil
	}
	removed, remaining, err := r.pruneAnonymizedSessionPayloads(call, tx, scope.TenantID, scope.UserID, limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSessionPayloadSweepOutcomeUnknown
	}
	state := SessionPayloadsDrained
	if remaining {
		state = SessionPayloadsRemaining
	}
	return SessionPayloadSweepResult{Removed: removed, State: state}, nil
}
