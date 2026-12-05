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

// ErrOrganizationSelectionSnapshotSweepOutcomeUnknown means the primary did not
// acknowledge commit. Retry the original scope without counting this attempt.
var ErrOrganizationSelectionSnapshotSweepOutcomeUnknown = errors.New("session/postgres: anonymization organization selection snapshot sweep outcome unknown")

// OrganizationSelectionSnapshotSweepState describes retained selection snapshots only.
type OrganizationSelectionSnapshotSweepState string

const (
	// OrganizationSelectionSnapshotsRemaining permits another bounded batch.
	OrganizationSelectionSnapshotsRemaining OrganizationSelectionSnapshotSweepState = "remaining"
	// OrganizationSelectionSnapshotsDrained means no intact selection snapshots remain.
	OrganizationSelectionSnapshotsDrained OrganizationSelectionSnapshotSweepState = "drained"
	// OrganizationSelectionSnapshotsRetainedUnderHold reveals no history or count.
	OrganizationSelectionSnapshotsRetainedUnderHold OrganizationSelectionSnapshotSweepState = "retained-under-hold"
	// OrganizationSelectionSnapshotsAwaitingCommit preserves an unresolved original command.
	OrganizationSelectionSnapshotsAwaitingCommit OrganizationSelectionSnapshotSweepState = "awaiting-commit"
)

// OrganizationSelectionSnapshotSweepResult counts acknowledged pairs, not all
// session data. It does not acknowledge the session consumer or terminalize a user.
type OrganizationSelectionSnapshotSweepResult struct {
	Removed int
	State   OrganizationSelectionSnapshotSweepState
}

// AnonymizedSessionOrganizationSelectionCleaner borrows the selected primary
// pool. It is safe for concurrent calls and starts no background work.
type AnonymizedSessionOrganizationSelectionCleaner struct {
	repository *Repository
	schema     string
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSessionOrganizationSelectionCleaner binds trusted dispatch to
// the frozen identity/session contract and retention revision. Install the
// validated disposition migration and subject index before enabling it.
func NewAnonymizedSessionOrganizationSelectionCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSessionOrganizationSelectionCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_organization_selection_retention"}
	}
	repo, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionOrganizationSelectionCleaner{repository: repo, schema: config.Schema, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies selected physical storage without reading history or applying migrations.
func (s *AnonymizedSessionOrganizationSelectionCleaner) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_organization_selection_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireOrganizationSelectionSnapshotSweepStorage(call, s.repository.pool.Raw(), s.schema)
}

// Sweep examines at most limit (1–32) candidates and locks at most one more
// for lookahead. Both snapshots are removed together only for exact original
// committed organization selections. Hold returns before native history reads.
// Unresolved originals remain intact; contradictory history rolls back the batch.
// Digests, terminal receipts, live sessions and memberships are not changed.
func (s *AnonymizedSessionOrganizationSelectionCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (OrganizationSelectionSnapshotSweepResult, error) {
	var zero OrganizationSelectionSnapshotSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_organization_selection_sweep"}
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
	work, err := kernel.LockUserAnonymizeOrganizationSelections(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if work.Held() {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return OrganizationSelectionSnapshotSweepResult{State: OrganizationSelectionSnapshotsRetainedUnderHold}, nil
	}
	if err := requireOrganizationSelectionSnapshotSweepStorage(call, tx, s.schema); err != nil {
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
		return zero, ErrOrganizationSelectionSnapshotSweepOutcomeUnknown
	}
	return result, nil
}

func (s *AnonymizedSessionOrganizationSelectionCleaner) sweep(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, work kernel.UserAnonymizeOrganizationSelectionWork, limit int) (OrganizationSelectionSnapshotSweepResult, error) {
	candidates, err := lockSnapshotCandidates(ctx, tx, organizationSelectionSnapshotCandidatesSQL(s.schema), scope, limit)
	if err != nil {
		return OrganizationSelectionSnapshotSweepResult{}, err
	}
	result := OrganizationSelectionSnapshotSweepResult{State: OrganizationSelectionSnapshotsDrained}
	if len(candidates) > limit {
		result.State = OrganizationSelectionSnapshotsRemaining
		candidates = candidates[:limit]
	}
	for _, candidate := range candidates {
		removed, err := s.dispose(ctx, tx, scope, work, candidate)
		if err != nil {
			return OrganizationSelectionSnapshotSweepResult{}, err
		}
		if !removed {
			result.State = OrganizationSelectionSnapshotsAwaitingCommit
			continue
		}
		result.Removed++
	}
	return result, nil
}

func (s *AnonymizedSessionOrganizationSelectionCleaner) dispose(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, work kernel.UserAnonymizeOrganizationSelectionWork, candidate sessionSnapshotCandidate) (bool, error) {
	id, lifecycle, err := candidate.transition()
	if err != nil {
		return false, err
	}
	binding, err := work.CommittedSelection(ctx, id, candidate.session, lifecycle.BeforeVersion, lifecycle.AfterVersion)
	var pending identity.InProgressError
	if errors.As(err, &pending) && pending.CommandID == id {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	lifecycle.EventType = "session.organization_changed.v1"
	row := tx.QueryRow(ctx, organizationSelectionHistorySQL(s.repository.schema), string(scope.TenantID), candidate.key)
	if _, err := scanOrganizationSelection(row, binding, lifecycle); err != nil {
		return false, readError(ctx, err)
	}
	tag, err := tx.Exec(ctx, organizationSelectionSnapshotDisposeSQL(s.schema), string(scope.TenantID), string(scope.UserID), candidate.key, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		return false, readError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return false, identity.ConflictError{}
	}
	return true, nil
}

func requireOrganizationSelectionSnapshotSweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema string) error {
	return requireSnapshotSweepStorage(ctx, reader, schema, "organization_selections", "organization_selections_subject_order", "organization_selections_snapshot_disposition")
}

func organizationSelectionSnapshotCandidatesSQL(schema string) string {
	return snapshotSweepCandidatesSQL(schema, "organization_selections")
}

func organizationSelectionSnapshotDisposeSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema, "organization_selections"}.Sanitize() + `
 SET source_record=NULL,successor_record=NULL,disposal_cascade_id=$4,disposal_generation=$5::text::numeric
 WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3 AND source_record IS NOT NULL AND successor_record IS NOT NULL`
}
