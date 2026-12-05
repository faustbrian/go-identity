package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSessionRotationSnapshotSweepOutcomeUnknown means the primary did not
// acknowledge commit. Retry the original scope without counting this attempt.
var ErrSessionRotationSnapshotSweepOutcomeUnknown = errors.New("session/postgres: anonymization rotation snapshot sweep outcome unknown")

// SessionRotationSnapshotSweepState describes only retained rotation snapshots.
type SessionRotationSnapshotSweepState string

const (
	// SessionRotationSnapshotsRemaining means another bounded batch can run.
	SessionRotationSnapshotsRemaining SessionRotationSnapshotSweepState = "remaining"
	// SessionRotationSnapshotsDrained means no intact snapshots remain.
	SessionRotationSnapshotsDrained SessionRotationSnapshotSweepState = "drained"
	// SessionRotationSnapshotsRetainedUnderHold reveals no history or count.
	SessionRotationSnapshotsRetainedUnderHold SessionRotationSnapshotSweepState = "retained-under-hold"
	// SessionRotationSnapshotsAwaitingCommit means an original command was pending.
	// Its owner must establish terminal history before it can drain.
	SessionRotationSnapshotsAwaitingCommit SessionRotationSnapshotSweepState = "awaiting-commit"
)

// SessionRotationSnapshotSweepResult counts acknowledged pairs, not all session
// artifacts. It does not acknowledge the session consumer or terminalize a user.
type SessionRotationSnapshotSweepResult struct {
	Removed int
	State   SessionRotationSnapshotSweepState
}

// AnonymizedSessionRotationSnapshotCleaner borrows the selected primary pool.
// It is safe for concurrent calls and starts no background work.
type AnonymizedSessionRotationSnapshotCleaner struct {
	repository *Repository
	schema     string
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSessionRotationSnapshotCleaner binds trusted dispatch to the
// frozen identity/session contract and retention revision. Install the subject
// and unique predecessor indexes and validated disposition, and upgrade readers
// before enabling cleanup.
func NewAnonymizedSessionRotationSnapshotCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSessionRotationSnapshotCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_rotation_snapshot_retention"}
	}
	repo, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionRotationSnapshotCleaner{repository: repo, schema: config.Schema, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies the physical, validated storage prerequisites without
// reading session history or applying migrations.
func (s *AnonymizedSessionRotationSnapshotCleaner) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_rotation_snapshot_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireRotationSnapshotSweepStorage(call, s.repository.pool.Raw(), s.schema)
}

// Sweep examines at most limit (1–32) candidates and locks at most one more
// for lookahead. Both snapshots are removed together only for exact original
// committed rotations. A hold returns before touching session storage. Invalid
// history fails the transaction; pending commands keep their snapshots. The
// original retired-token authority facts survive and cannot renew authentication.
func (s *AnonymizedSessionRotationSnapshotCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (SessionRotationSnapshotSweepResult, error) {
	var zero SessionRotationSnapshotSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_rotation_snapshot_sweep"}
	}
	repo := s.repository
	call, cancel := context.WithTimeout(ctx, repo.maximumDuration)
	defer cancel()
	tx, err := repo.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	work, err := kernel.LockUserAnonymizeSessionRotations(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if work.Held() {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return SessionRotationSnapshotSweepResult{State: SessionRotationSnapshotsRetainedUnderHold}, nil
	}
	if err := requireRotationSnapshotSweepStorage(call, tx, s.schema); err != nil {
		return zero, err
	}
	result, err := s.sweep(call, tx, scope, work, limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSessionRotationSnapshotSweepOutcomeUnknown
	}
	return result, nil
}

func (s *AnonymizedSessionRotationSnapshotCleaner) sweep(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, work kernel.UserAnonymizeSessionRotationWork, limit int) (SessionRotationSnapshotSweepResult, error) {
	var zero SessionRotationSnapshotSweepResult
	candidates, err := lockSnapshotCandidates(ctx, tx, rotationSnapshotSweepCandidatesSQL(s.schema), scope, limit)
	if err != nil {
		return zero, err
	}
	result := SessionRotationSnapshotSweepResult{State: SessionRotationSnapshotsDrained}
	if len(candidates) > limit {
		result.State = SessionRotationSnapshotsRemaining
		candidates = candidates[:limit]
	}
	for _, candidate := range candidates {
		removed, err := s.dispose(ctx, tx, scope, work, candidate)
		if err != nil {
			return zero, err
		}
		if !removed {
			result.State = SessionRotationSnapshotsAwaitingCommit
			continue
		}
		result.Removed++
	}
	return result, nil
}

func (s *AnonymizedSessionRotationSnapshotCleaner) dispose(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, work kernel.UserAnonymizeSessionRotationWork, candidate sessionSnapshotCandidate) (bool, error) {
	id, lifecycle, err := candidate.transition()
	if err != nil {
		return false, err
	}
	binding, err := work.CommittedRotation(ctx, id, candidate.session, lifecycle.BeforeVersion, lifecycle.AfterVersion)
	var pending identity.InProgressError
	if errors.As(err, &pending) && pending.CommandID == id {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	version, err := rotationSnapshotOriginalFamilyVersion(ctx, tx, s.repository.rotationSelect(), candidate.key, binding, lifecycle)
	if err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, rotationSnapshotSweepDisposeSQL(s.schema), string(scope.TenantID), string(scope.UserID), candidate.key,
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), strconv.FormatUint(version, 10))
	if err != nil {
		return false, readError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return false, identity.ConflictError{}
	}
	return true, nil
}

func rotationSnapshotOriginalFamilyVersion(ctx context.Context, tx pgx.Tx, query string, key []byte, binding identity.CommandBinding, lifecycle kernel.LifecyclePlan) (uint64, error) {
	rows, err := tx.Query(ctx, query, string(binding.TenantID), key)
	if err != nil {
		return 0, readError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return 0, readError(ctx, rows.Err())
	}
	retained, err := scanRotation(rows, binding, lifecycle)
	if err != nil {
		return 0, readError(ctx, err)
	}
	// A rotation must have exactly one retained predecessor. Validate the
	// complete original row and retirement under the candidate's row lock.
	if rows.Next() || rows.Err() != nil {
		return 0, readError(ctx, rows.Err())
	}
	source, err := retained.source.Bindings()
	if err != nil {
		return 0, identity.UnavailableError{}
	}
	vector, err := source.Authority.Bindings()
	version := vector.SessionFamily.Version
	if err != nil || version == 0 || version == ^uint64(0) {
		return 0, identity.UnavailableError{}
	}
	return version, nil
}

func requireRotationSnapshotSweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema string) error {
	if err := requireSnapshotSweepStorage(ctx, reader, schema, "session_rotations", "session_rotations_subject_order", "session_rotations_snapshot_disposition"); err != nil {
		return err
	}
	var uniquePredecessor bool
	if err := reader.QueryRow(ctx, rotationSnapshotPredecessorReadySQL,
		pgx.Identifier{schema, "retired_tokens_rotation_command"}.Sanitize(), pgx.Identifier{schema, "retired_tokens"}.Sanitize()).Scan(&uniquePredecessor); err != nil || ctx.Err() != nil {
		return readError(ctx, err)
	}
	if !uniquePredecessor {
		return identity.UnavailableError{}
	}
	return nil
}

const rotationSnapshotPredecessorReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass($1) AND i.indrelid=pg_catalog.to_regclass($2)
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indisunique AND i.indimmediate
 AND a.amname='btree' AND i.indnkeyatts=2 AND i.indnatts=2
 AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indkey[0]=1 AND i.indkey[1]=8
 AND i.indoption[0]=0 AND i.indoption[1]=0
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation AND i.indcollation[1]=0
)`

func rotationSnapshotSweepCandidatesSQL(schema string) string {
	return snapshotSweepCandidatesSQL(schema, "session_rotations")
}

func rotationSnapshotSweepDisposeSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema, "session_rotations"}.Sanitize() + `
 SET source_record=NULL,successor_record=NULL,disposal_cascade_id=$4,disposal_generation=$5::text::numeric,source_family_version=$6::text::numeric
 WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3 AND source_record IS NOT NULL AND successor_record IS NOT NULL`
}
