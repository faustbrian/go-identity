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

// ErrLastLoginMethodSweepOutcomeUnknown means the primary did not acknowledge
// whether removal committed. Retry the original admitted scope; never report
// removals from the unacknowledged attempt.
var ErrLastLoginMethodSweepOutcomeUnknown = errors.New("session/postgres: anonymization last-login-method sweep outcome unknown")

// LastLoginMethodSweepState describes only optional last-login preferences,
// not the session consumer's remaining artifacts or lifecycle acknowledgement.
type LastLoginMethodSweepState string

const (
	// LastLoginMethodsRemaining means another bounded batch can be attempted.
	LastLoginMethodsRemaining LastLoginMethodSweepState = "remaining"
	// LastLoginMethodsDrained means no preference rows remained at the locked
	// primary observation, including consent-only and cleared preferences.
	LastLoginMethodsDrained LastLoginMethodSweepState = "drained"
	// LastLoginMethodsRetainedUnderHold means preferences were neither read nor
	// changed. It intentionally does not disclose whether preferences exist.
	LastLoginMethodsRetainedUnderHold LastLoginMethodSweepState = "retained-under-hold"
)

// LastLoginMethodSweepResult counts only rows removed by an acknowledged
// transaction. It is not a consumer acknowledgement or terminal user state.
type LastLoginMethodSweepResult struct {
	Removed int
	State   LastLoginMethodSweepState
}

// AnonymizedLastLoginMethodCleaner borrows the selected primary pool for
// bounded preference cleanup under the admitted identity/session contract.
// It is safe for concurrent calls and owns no background work.
type AnonymizedLastLoginMethodCleaner struct {
	repository *Repository
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedLastLoginMethodCleaner selects the exact session consumer
// contract and retention revision. Install LastLoginMethodMigrationSource and
// its validation before enabling this optional worker; absent storage fails
// closed rather than reporting drained. Pending admission suspends the user,
// so the separate optional terminal-status erasure trigger cannot replace this
// cleanup before the session consumer acknowledges its work.
func NewAnonymizedLastLoginMethodCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedLastLoginMethodCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_last_login_method_retention"}
	}
	repository, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedLastLoginMethodCleaner{repository: repository, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// Sweep removes at most limit (1–32) preference namespaces for the exact
// original pending subject in one bounded transaction. Scope is trusted worker
// dispatch, not a public request. A live hold preserves rows without reading
// them. No command, cache, session payload, acknowledgement or user status is
// changed. Repeat the same scope after a remaining result or unknown commit.
func (s *AnonymizedLastLoginMethodCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (LastLoginMethodSweepResult, error) {
	var zero LastLoginMethodSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_last_login_method_sweep"}
	}
	repository := s.repository
	call, cancel := context.WithTimeout(ctx, repository.maximumDuration)
	defer cancel()
	tx, err := repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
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
		return LastLoginMethodSweepResult{State: LastLoginMethodsRetainedUnderHold}, nil
	}
	result, err := sweepAnonymizedLastLoginMethods(call, tx, repository.schema, string(scope.TenantID), string(scope.UserID), limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrLastLoginMethodSweepOutcomeUnknown
	}
	return result, nil
}

func sweepAnonymizedLastLoginMethods(ctx context.Context, tx pgx.Tx, schema, tenant, subject string, limit int) (LastLoginMethodSweepResult, error) {
	var zero LastLoginMethodSweepResult
	rows, err := tx.Query(ctx, lastLoginMethodSweepCandidatesSQL(schema), tenant, subject, int32(limit+1)) // #nosec G115 -- Sweep checks the limit to 1..32.
	if err != nil {
		return zero, readError(ctx, err)
	}
	namespaces, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return zero, readError(ctx, err)
	}
	result := LastLoginMethodSweepResult{State: LastLoginMethodsDrained}
	if len(namespaces) > limit {
		result.State = LastLoginMethodsRemaining
		namespaces = namespaces[:limit]
	}
	for _, namespace := range namespaces {
		tag, err := tx.Exec(ctx, lastLoginMethodSweepDeleteSQL(schema), tenant, subject, namespace)
		if err != nil {
			return zero, readError(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		result.Removed++
	}
	return result, nil
}

func lastLoginMethodSweepCandidatesSQL(schema string) string {
	// The installed primary key (tenant_id,user_id,namespace) provides ordered
	// subject-local selection. The admission's user lock fences late writers;
	// row locks keep the following point deletes tied to these exact candidates.
	return `SELECT namespace FROM ` + schema + `.last_login_methods
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY namespace LIMIT $3::integer FOR UPDATE`
}

func lastLoginMethodSweepDeleteSQL(schema string) string {
	return `DELETE FROM ` + schema + `.last_login_methods
 WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`
}
