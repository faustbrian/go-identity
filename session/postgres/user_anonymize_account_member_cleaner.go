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

// ErrAccountMemberSweepOutcomeUnknown means the primary did not acknowledge
// whether the bounded removal committed. Retry the original admitted scope.
var ErrAccountMemberSweepOutcomeUnknown = errors.New("session/postgres: anonymization account-member sweep outcome unknown")

// AccountMemberSweepState describes only account-set membership cleanup, not
// the whole session consumer or anonymization cascade.
type AccountMemberSweepState string

const (
	// AccountMembersRemaining means another bounded sweep can be attempted.
	AccountMembersRemaining AccountMemberSweepState = "remaining"
	// AccountMembersDrained means the admitted subject's memberships are drained.
	AccountMembersDrained AccountMemberSweepState = "drained"
	// AccountMembersRetainedUnderHold means membership was neither read nor changed.
	AccountMembersRetainedUnderHold AccountMemberSweepState = "retained-under-hold"
)

// AccountMemberSweepResult counts exact subject memberships removed by this
// acknowledged transaction. It is not a consumer acknowledgement.
type AccountMemberSweepResult struct {
	Removed int
	State   AccountMemberSweepState
}

// AnonymizedSessionAccountMemberCleaner borrows the selected primary session
// repository for bounded cleanup under the admitted identity/session contract.
// It is safe for concurrent calls and owns no background work.
type AnonymizedSessionAccountMemberCleaner struct {
	repository *Repository
	schema     string
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSessionAccountMemberCleaner selects the exact session consumer
// contract and retention revision. Install the account-set schema and
// UserAnonymizeAccountMemberMigrationSource before enabling the worker.
func NewAnonymizedSessionAccountMemberCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSessionAccountMemberCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_account_member_retention"}
	}
	repo, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSessionAccountMemberCleaner{repository: repo, schema: config.Schema, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies that the exact subject index is present on the selected
// primary. It reads no account or preference rows and does not apply or attest
// migration history. Sweep repeats this physical check before querying members.
func (s *AnonymizedSessionAccountMemberCleaner) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_account_member_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireAccountMemberSweepIndex(call, s.repository.pool.Raw(), s.schema)
}

// Sweep prunes up to limit (1–32) exact target memberships from the original
// admitted scope in one transaction. A surviving parent keeps its custody and
// lifetime, advances its CAS version, and loses the active pointer only if it
// referred to the removed member. If no members survive, the parent is deleted.
// Session payloads, families and retained effect evidence are not changed.
func (s *AnonymizedSessionAccountMemberCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (AccountMemberSweepResult, error) {
	var zero AccountMemberSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_account_member_sweep"}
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
		return AccountMemberSweepResult{State: AccountMembersRetainedUnderHold}, nil
	}
	result, err := sweepAnonymizedAccountMembers(call, tx, s.schema, string(scope.TenantID), string(scope.UserID), limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrAccountMemberSweepOutcomeUnknown
	}
	return result, nil
}

func sweepAnonymizedAccountMembers(ctx context.Context, tx pgx.Tx, schema, tenant, subject string, limit int) (AccountMemberSweepResult, error) {
	var zero AccountMemberSweepResult
	if err := requireAccountMemberSweepIndex(ctx, tx, schema); err != nil {
		return zero, err
	}
	rows, err := tx.Query(ctx, accountMemberSweepCandidatesSQL(schema), tenant, subject, int32(limit+1)) // #nosec G115 -- Sweep checks the limit to 1..32.
	if err != nil {
		return zero, readError(ctx, err)
	}
	containers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return zero, readError(ctx, err)
	}
	result := AccountMemberSweepResult{State: AccountMembersDrained}
	if len(containers) > limit {
		result.State = AccountMembersRemaining
		containers = containers[:limit]
	}
	// Acquire parent locks in the same container order for overlapping sweeps.
	// Read target/sibling members only after acquiring each parent lock so an
	// enrollment that committed while we waited is visible to the count.
	for _, container := range containers {
		removed, err := removeAnonymizedAccountMember(ctx, tx, schema, tenant, subject, container)
		if err != nil {
			return zero, err
		}
		if removed {
			result.Removed++
		}
	}
	return result, nil
}

type accountMemberIndexReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func requireAccountMemberSweepIndex(ctx context.Context, reader accountMemberIndexReader, schema string) error {
	var ready bool
	if err := reader.QueryRow(ctx, accountMemberSweepIndexReadySQL,
		pgx.Identifier{schema, "session_account_subject_order"}.Sanitize(), pgx.Identifier{schema, "session_account_members"}.Sanitize()).Scan(&ready); err != nil || ctx.Err() != nil {
		return readError(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func removeAnonymizedAccountMember(ctx context.Context, tx pgx.Tx, schema, tenant, subject, container string) (bool, error) {
	var version string
	err := tx.QueryRow(ctx, accountMemberSweepParentSQL(schema), tenant, container).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // A concurrent whole-container removal already finished this member.
	}
	if err != nil {
		return false, readError(ctx, err)
	}
	var originalSession string
	var hasOther bool
	err = tx.QueryRow(ctx, accountMemberSweepTargetSQL(schema), tenant, container, subject).Scan(&originalSession, &hasOther)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, readError(ctx, err)
	}
	if !hasOther {
		// With the parent locked and one member remaining, the FK's cascade
		// removes exactly that member. The retained effects have no parent FK.
		tag, err := tx.Exec(ctx, accountMemberSweepDeleteParentSQL(schema), tenant, container, version)
		return tag.RowsAffected() == 1 && err == nil, accountMemberSweepWriteResult(ctx, tag.RowsAffected(), err)
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed == 0 || parsed == ^uint64(0) {
		return false, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, accountMemberSweepAdvanceSQL(schema), tenant, container, version, originalSession)
	if err := accountMemberSweepWriteResult(ctx, tag.RowsAffected(), err); err != nil {
		return false, err
	}
	tag, err = tx.Exec(ctx, accountMemberSweepDeleteSQL(schema), tenant, container, subject, originalSession)
	return tag.RowsAffected() == 1 && err == nil, accountMemberSweepWriteResult(ctx, tag.RowsAffected(), err)
}

func accountMemberSweepWriteResult(ctx context.Context, affected int64, err error) error {
	if err != nil {
		return readError(ctx, err)
	}
	if affected != 1 {
		return identity.ConflictError{}
	}
	return nil
}
