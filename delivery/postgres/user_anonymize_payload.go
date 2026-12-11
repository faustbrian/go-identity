package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UserAnonymizePayloadConfig selects the exact frozen delivery contract and
// trusted audit attribution. Do not construct it from dispatch payloads.
// MaximumDuration is 1ms..5s, bounded further by the caller's deadline.
type UserAnonymizePayloadConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	AuditActorID           identity.ActorID
	AuditCorrelationID     string
	AuditPolicyID          string
	AuditPolicyVersion     uint64
}

func (UserAnonymizePayloadConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "postgres.UserAnonymizePayloadConfig(redacted)")
}

// UserAnonymizePayloadResult reports only the committed effects of the invoked
// queued operation. QueuedRemaining means that operation has more eligible
// work; a false value is not a consumer acknowledgement or proof of closure.
type UserAnonymizePayloadResult struct {
	Erased          int
	QueuedRemaining bool
	Held            bool
}

// UserAnonymizePayloadCleaner erases scoped delivery payloads in trusted
// anonymization work. It borrows the primary and retained digest keys;
// it owns no providers, background work or credentials' authoritative state.
type UserAnonymizePayloadCleaner struct {
	pool      *pgxpool.Pool
	custody   *intentStore
	timeout   time.Duration
	selection kernel.UserAnonymizeConsumerSelection
	audit     workerAudit
}

// NewUserAnonymizePayloadCleaner selects immutable configuration without I/O.
// Install the native privacy admission, delivery state/audit and payload
// migrations before running it. The caller owns the primary and contributor.
func NewUserAnonymizePayloadCleaner(pool *database.Pool, custody *Contributor, c UserAnonymizePayloadConfig) (*UserAnonymizePayloadCleaner, error) {
	if pool == nil || pool.Raw() == nil || custody == nil || custody.store == nil || custody.store.codec == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second ||
		c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) || c.RetentionPolicyVersion == 0 ||
		!workerAuditToken(string(c.AuditActorID)) || !workerAuditToken(c.AuditCorrelationID) ||
		!workerAuditToken(c.AuditPolicyID) || c.AuditPolicyVersion == 0 {
		return nil, delivery.ErrInvalidInput
	}
	return &UserAnonymizePayloadCleaner{
		pool: pool.Raw(), custody: custody.store, timeout: c.MaximumDuration,
		selection: kernel.UserAnonymizeConsumerSelection{
			ID: "identity/delivery", Contract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion,
		},
		audit: workerAudit{actor: string(c.AuditActorID), correlation: c.AuditCorrelationID,
			policy: c.AuditPolicyID, policyVersion: c.AuditPolicyVersion},
	}, nil
}

// EraseQueued retires 1..16 eligible payloads from the exact already-admitted
// generation. A hold makes no change. Every retirement atomically clears
// ciphertext, key custody and retry scheduling and records a protected local
// outcome. An unknown commit returns no result; repeat the same admitted scope
// to continue without mutating retired effects. No provider is contacted.
func (s *UserAnonymizePayloadCleaner) EraseQueued(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizePayloadResult, error) {
	result, err := s.erasePayloadBatch(ctx, scope, limit, anonymizePayloadBatchPlan{
		readySQL: queuedPayloadIndexReadySQL, candidatesSQL: queuedPayloadCandidatesSQL, erase: s.eraseQueuedPayload,
	})
	return UserAnonymizePayloadResult{Erased: result.erased, QueuedRemaining: result.more, Held: result.held}, err
}

type anonymizePayloadBatchPlan struct {
	readySQL, candidatesSQL string
	erase                   func(context.Context, pgx.Tx, payloadBinding) error
}

type anonymizePayloadBatchResult struct {
	erased int
	more   bool
	held   bool
}

func (s *UserAnonymizePayloadCleaner) erasePayloadBatch(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int, plan anonymizePayloadBatchPlan) (anonymizePayloadBatchResult, error) {
	// Each row can temporarily carry a half-megabyte authenticated envelope;
	// keep the locked transport bounded, including the single look-ahead row.
	if limit < 1 || limit > 16 {
		return anonymizePayloadBatchResult{}, delivery.ErrInvalidInput
	}
	selectLocked := func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]payloadBinding, bool, error) {
		return s.lockedUserPayloads(ctx, tx, scope, int32(limit), plan)
	}
	return s.eraseAdmittedPayloads(ctx, scope, selectLocked, plan.erase)
}

func (s *UserAnonymizePayloadCleaner) eraseAdmittedPayloads(ctx context.Context, scope kernel.UserAnonymizeCascadeScope,
	selectLocked func(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope) ([]payloadBinding, bool, error),
	erase func(context.Context, pgx.Tx, payloadBinding) error,
) (anonymizePayloadBatchResult, error) {
	var zero anonymizePayloadBatchResult
	if ctx == nil || s == nil || s.pool == nil || s.custody == nil {
		return zero, delivery.ErrInvalidInput
	}
	w, stop := context.WithTimeout(ctx, s.timeout)
	defer stop()
	tx, err := s.pool.Begin(w)
	if err != nil {
		return zero, attemptFailure(w, err)
	}
	defer rollbackAttempt(tx)

	admission, err := kernel.LockUserAnonymizeConsumerAdmission(w, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return anonymizePayloadBatchResult{held: true}, nil
	}

	batch, more, err := selectLocked(w, tx, scope)
	if err != nil || len(batch) == 0 {
		return zero, err
	}
	for _, binding := range batch {
		if err := erase(w, tx, binding); err != nil {
			return zero, err
		}
	}
	if err := tx.Commit(w); err != nil {
		if errors.Is(err, pgx.ErrTxCommitRollback) {
			return zero, delivery.ErrUnavailable
		}
		return zero, delivery.ErrOutcomeUnknown
	}
	return anonymizePayloadBatchResult{erased: len(batch), more: more}, nil
}
