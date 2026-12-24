package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSessionUpdateSnapshotSweepOutcomeUnknown means the primary did not
// acknowledge commit. Retry the original scope without counting this attempt.
var ErrSessionUpdateSnapshotSweepOutcomeUnknown = errors.New("session/postgres: anonymization update snapshot sweep outcome unknown")

// SessionUpdateSnapshotSweepState describes only retained update snapshots.
type SessionUpdateSnapshotSweepState string

const (
	// SessionUpdateSnapshotsRemaining means another bounded batch can run.
	SessionUpdateSnapshotsRemaining SessionUpdateSnapshotSweepState = "remaining"
	// SessionUpdateSnapshotsDrained means no intact snapshots remain.
	SessionUpdateSnapshotsDrained SessionUpdateSnapshotSweepState = "drained"
	// SessionUpdateSnapshotsRetainedUnderHold reveals no history or count.
	SessionUpdateSnapshotsRetainedUnderHold SessionUpdateSnapshotSweepState = "retained-under-hold"
	// SessionUpdateSnapshotsAwaitingCommit means an original command was still
	// pending. Its owner must establish terminal history before it can drain.
	SessionUpdateSnapshotsAwaitingCommit SessionUpdateSnapshotSweepState = "awaiting-commit"
)

// SessionUpdateSnapshotSweepResult counts acknowledged pairs, not all session
// artifacts. It does not acknowledge the session consumer or terminalize a user.
type SessionUpdateSnapshotSweepResult struct {
	Removed int
	State   SessionUpdateSnapshotSweepState
}

// AnonymizedSessionUpdateSnapshotCleaner borrows the selected primary pool.
// It is safe for concurrent calls and starts no background work.
type AnonymizedSessionUpdateSnapshotCleaner struct {
	repository *Repository
	schema     string
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSessionUpdateSnapshotCleaner binds trusted worker dispatch to
// the exact frozen identity/session contract and retention revision. Install
// the subject index and validated disposition migration before enabling it.
func NewAnonymizedSessionUpdateSnapshotCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSessionUpdateSnapshotCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_update_snapshot_retention"}
	}
	repo, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionUpdateSnapshotCleaner{repository: repo, schema: config.Schema, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies the physical, validated storage prerequisites without
// reading session history or applying migrations.
func (s *AnonymizedSessionUpdateSnapshotCleaner) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_update_snapshot_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireUpdateSnapshotSweepStorage(call, s.repository.pool.Raw(), s.schema)
}

// Sweep examines at most limit (1–32) candidates and locks at most one more
// for lookahead. Both snapshots are removed together only for exact original
// committed updates. A current hold returns before touching session storage;
// invalid history fails the whole transaction. Digests, terminal receipts,
// and independent rotation/replay evidence are not changed.
func (s *AnonymizedSessionUpdateSnapshotCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (SessionUpdateSnapshotSweepResult, error) {
	var zero SessionUpdateSnapshotSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_update_snapshot_sweep"}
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
	work, err := kernel.LockUserAnonymizeSessionUpdates(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if work.Held() {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return SessionUpdateSnapshotSweepResult{State: SessionUpdateSnapshotsRetainedUnderHold}, nil
	}
	if err := requireUpdateSnapshotSweepStorage(call, tx, s.schema); err != nil {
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
		return zero, ErrSessionUpdateSnapshotSweepOutcomeUnknown
	}
	return result, nil
}

type sessionSnapshotCandidate struct {
	key                    []byte
	session, before, after string
}

func lockSnapshotCandidates(ctx context.Context, tx pgx.Tx, query string, scope kernel.UserAnonymizeCascadeScope, limit int) ([]sessionSnapshotCandidate, error) {
	rows, err := tx.Query(ctx, query, string(scope.TenantID), string(scope.UserID), int32(limit+1)) // #nosec G115 -- every Sweep caller checks the limit to 1..32.
	if err != nil {
		return nil, readError(ctx, err)
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate sessionSnapshotCandidate, err error) {
		err = row.Scan(&candidate.key, &candidate.session, &candidate.before, &candidate.after)
		return candidate, err
	})
	if err != nil {
		return nil, readError(ctx, err)
	}
	return candidates, nil
}

func (c sessionSnapshotCandidate) transition() (identity.CommandID, kernel.LifecyclePlan, error) {
	id, idErr := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(c.key))
	before, beforeErr := strconv.ParseUint(c.before, 10, 64)
	after, afterErr := strconv.ParseUint(c.after, 10, 64)
	if idErr != nil || beforeErr != nil || afterErr != nil || before == 0 || before == ^uint64(0) || after != before+1 {
		return "", kernel.LifecyclePlan{}, identity.UnavailableError{}
	}
	return id, kernel.LifecyclePlan{BeforeVersion: before, AfterVersion: after}, nil
}

func (s *AnonymizedSessionUpdateSnapshotCleaner) sweep(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, work kernel.UserAnonymizeSessionUpdateWork, limit int) (SessionUpdateSnapshotSweepResult, error) {
	var zero SessionUpdateSnapshotSweepResult
	candidates, err := lockSnapshotCandidates(ctx, tx, updateSnapshotSweepCandidatesSQL(s.schema), scope, limit)
	if err != nil {
		return zero, err
	}
	result := SessionUpdateSnapshotSweepResult{State: SessionUpdateSnapshotsDrained}
	if len(candidates) > limit {
		result.State = SessionUpdateSnapshotsRemaining
		candidates = candidates[:limit]
	}
	for _, candidate := range candidates {
		removed, err := s.dispose(ctx, tx, scope, work, candidate)
		if err != nil {
			return zero, err
		}
		if !removed {
			result.State = SessionUpdateSnapshotsAwaitingCommit
			continue
		}
		result.Removed++
	}
	return result, nil
}

func (s *AnonymizedSessionUpdateSnapshotCleaner) dispose(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, work kernel.UserAnonymizeSessionUpdateWork, candidate sessionSnapshotCandidate) (bool, error) {
	id, lifecycle, err := candidate.transition()
	if err != nil {
		return false, err
	}
	binding, err := work.CommittedUpdate(ctx, id, candidate.session, lifecycle.BeforeVersion, lifecycle.AfterVersion)
	// The native custody seam returns an unkeyed conflict for a verified pending
	// plan. A terminal conflict comes from the original journal and is keyed;
	// that is contradictory snapshot history, not another pending candidate.
	var conflict identity.ConflictError
	if errors.As(err, &conflict) && conflict.CommandID == "" {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := scanUpdate(tx.QueryRow(ctx, s.repository.updateSelect(), string(scope.TenantID), candidate.key), binding, lifecycle); err != nil {
		return false, readError(ctx, err)
	}
	tag, err := tx.Exec(ctx, updateSnapshotSweepDisposeSQL(s.schema), string(scope.TenantID), string(scope.UserID), candidate.key, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		return false, readError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return false, identity.ConflictError{}
	}
	return true, nil
}

type snapshotSweepStorageReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func requireUpdateSnapshotSweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema string) error {
	return requireSnapshotSweepStorage(ctx, reader, schema, "session_updates", "session_updates_subject_order", "session_updates_snapshot_disposition")
}

func requireSnapshotSweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema, table, index, constraint string) error {
	return requireScopedSnapshotSweepStorage(ctx, reader, schema, table, index, constraint, "(source_record IS NOT NULL)", false)
}

func requireScopedSnapshotSweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema, table, index, constraint, predicate string, collatedID bool) error {
	var ready bool
	if err := reader.QueryRow(ctx, snapshotSweepStorageSQL, pgx.Identifier{schema, index}.Sanitize(),
		pgx.Identifier{schema, table}.Sanitize(), constraint, predicate, collatedID).Scan(&ready); err != nil || ctx.Err() != nil {
		return readError(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

const snapshotSweepStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass($1) AND i.indrelid=pg_catalog.to_regclass($2)
 AND i.indisvalid AND i.indisready AND i.indislive
 AND a.amname='btree' AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL
 AND i.indkey[0]=1 AND i.indkey[1]=4 AND i.indkey[2]=2
 AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=0
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[1]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[2]=(CASE WHEN $5::boolean THEN 'pg_catalog."C"'::pg_catalog.regcollation::oid ELSE 0::oid END)
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)=$4::text
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint d WHERE d.conrelid=i.indrelid
 AND d.conname=$3 AND d.contype='c' AND d.convalidated)
)`

func updateSnapshotSweepCandidatesSQL(schema string) string {
	return snapshotSweepCandidatesSQL(schema, "session_updates")
}

func snapshotSweepCandidatesSQL(schema, table string) string {
	// Keep subject order visible to the planner so dense histories prefer
	// the partial subject index instead of scanning sibling users by command.
	return `SELECT command_id,session_id,before_version::text,after_version::text FROM ` + pgx.Identifier{schema, table}.Sanitize() + `
 WHERE tenant_id=$1 AND user_id BETWEEN $2 AND $2 AND source_record IS NOT NULL ORDER BY user_id,command_id LIMIT $3::integer FOR UPDATE`
}

func updateSnapshotSweepDisposeSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema, "session_updates"}.Sanitize() + `
 SET source_record=NULL,successor_record=NULL,disposal_cascade_id=$4,disposal_generation=$5::text::numeric
 WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3 AND source_record IS NOT NULL AND successor_record IS NOT NULL`
}
