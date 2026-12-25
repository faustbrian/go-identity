package mfapostgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeRecoveryPage visits one retained recovery set and its at-most64
// code rows. Start with an empty AfterSetID and retain NextSetID only after the
// borrowing transaction commits. The cursor is trusted dispatch state, never
// proof that preceding pages ran or that the MFA consumer is complete.
type UserAnonymizeRecoveryPage struct{ AfterSetID string }

// Format keeps retained set identity out of diagnostics.
func (UserAnonymizeRecoveryPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeRecoveryPage(redacted)"))
}

// UserAnonymizeRecoveryPageResult describes provisional local effects only.
// Examined is zero or one; More reports a retained-set lookahead. Retired means
// a pending/active set transitioned to state3. ErasedCodes includes consumed
// digests. No set/code row or original consumption/creation metadata is deleted.
// Held returns no cursor or effects. This is not an MFA acknowledgement.
type UserAnonymizeRecoveryPageResult struct {
	Held, More, Retired bool
	Examined            uint8
	ErasedCodes         uint16
	NextSetID           string
}

// Format keeps set identity and provisional state out of diagnostics.
func (UserAnonymizeRecoveryPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeRecoveryPageResult(redacted)"))
}

// EraseUserAnonymizeRecoveryPage admits only the original committed account
// anonymization generation, frozen identity/mfa selection and current hold.
// Held accounts are untouched. A released page retires one exact native set
// and erases its digests, retaining code cardinality, original set version,
// code_count, key-version correlation, creation and consumption history.
// A changed page advances set row_version and factor generation once without
// changing active_factors. Already-retired fully erased sets remain unchanged.
//
// Install UserAnonymizeRecoveryCodeErasureMigrationSource before selecting this
// operation; it never installs or relaxes schema at runtime. The caller supplies
// the same primary transaction and a finite context, owns commit/rollback and
// retention policy, and must roll back every error. Existing native subject/set
// and code-primary indexes bound enumeration; no credentials are read or given
// back. This grants no authentication, secret delivery or full-MFA completion.
func EraseUserAnonymizeRecoveryPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeRecoveryPage) (UserAnonymizeRecoveryPageResult, error) {
	var zero UserAnonymizeRecoveryPageResult
	if ctx == nil || selection.ID != "identity/mfa" {
		return zero, identity.InvalidInputError{Field: "user_anonymize_recovery_page"}
	}
	if page.AfterSetID != "" {
		if _, err := identity.ParseCommandID(page.AfterSetID); err != nil {
			return zero, identity.InvalidInputError{Field: "user_anonymize_recovery_page"}
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeRecoveryPageResult{Held: true}, nil
	}
	return eraseUserAnonymizeRecoveryPage(ctx, tx, scope, page)
}

func eraseUserAnonymizeRecoveryPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeRecoveryPage) (UserAnonymizeRecoveryPageResult, error) {
	var zero UserAnonymizeRecoveryPageResult
	tenant, user := string(scope.TenantID), string(scope.UserID)
	var version string
	var active int32
	err := tx.QueryRow(ctx, userAnonymizeFactorRootSQL, tenant, user).Scan(&version, &active)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(ctx) == nil {
		return zero, nil
	}
	if err != nil {
		return zero, err
	}
	if err := validatePrivacyTOTPExportAuthority(version, active); err != nil {
		return zero, err
	}
	rows, err := tx.Query(ctx, userAnonymizeRecoverySetPageSQL, tenant, user, page.AfterSetID)
	if err != nil {
		return zero, err
	}
	sets, err := readUserAnonymizeRecoverySets(rows, page.AfterSetID)
	if err != nil {
		return zero, err
	}
	if len(sets) == 0 {
		return zero, nil
	}
	set := sets[0]
	result := UserAnonymizeRecoveryPageResult{Examined: 1, More: len(sets) == 2, NextSetID: set.id}
	rows, err = tx.Query(ctx, userAnonymizeRecoveryCodeRowsSQL, tenant, set.id)
	if err != nil {
		return zero, err
	}
	present, err := readUserAnonymizeRecoveryCodes(rows, set.count)
	if err != nil {
		return zero, err
	}
	if set.state != 3 && present != set.count {
		return zero, identity.UnavailableError{}
	}
	if set.state == 3 && present == 0 {
		return result, nil
	}
	if set.version == math.MaxUint64 || version == "18446744073709551615" {
		return zero, identity.ForbiddenError{}
	}
	tag, err := tx.Exec(ctx, userAnonymizeRecoveryRetireSQL, tenant, user, set.id, strconv.FormatUint(set.version, 10), set.state)
	if err != nil {
		return zero, err
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	tag, err = tx.Exec(ctx, userAnonymizeRecoveryEraseSQL, tenant, user, set.id)
	if err != nil {
		return zero, err
	}
	if tag.RowsAffected() != int64(present) {
		return zero, identity.ConflictError{}
	}
	tag, err = tx.Exec(ctx, userAnonymizeRecoveryAuthoritySQL, tenant, user, version, active)
	if err != nil {
		return zero, err
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	result.Retired, result.ErasedCodes = set.state != 3, uint16(present)
	return result, nil
}

type userAnonymizeRecoverySet struct {
	id      string
	version uint64
	state   int16
	count   int16
}

func readUserAnonymizeRecoverySets(rows pgx.Rows, after string) ([]userAnonymizeRecoverySet, error) {
	defer rows.Close()
	sets := make([]userAnonymizeRecoverySet, 0, 2)
	for rows.Next() {
		var set userAnonymizeRecoverySet
		var version string
		if err := rows.Scan(&set.id, &version, &set.state, &set.count); err != nil {
			return nil, err
		}
		parsed, err := strconv.ParseUint(version, 10, 64)
		_, idErr := identity.ParseCommandID(set.id)
		if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != version || idErr != nil || set.id <= after ||
			set.state < 1 || set.state > 3 || set.count < 1 || set.count > 64 || len(sets) == 2 {
			return nil, identity.UnavailableError{}
		}
		set.version, after = parsed, set.id
		sets = append(sets, set)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sets, nil
}

func readUserAnonymizeRecoveryCodes(rows pgx.Rows, count int16) (int16, error) {
	defer rows.Close()
	var actual, present int16
	for rows.Next() {
		var index int16
		var material bool
		if err := rows.Scan(&index, &material); err != nil {
			return 0, err
		}
		if actual >= count || index != actual {
			return 0, identity.UnavailableError{}
		}
		actual++
		if material {
			present++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if actual != count {
		return 0, identity.UnavailableError{}
	}
	return present, nil
}

// The full-key lower bound and matching prefix upper bound select exactly one
// non-null native subject after its cursor, including the empty starting cursor.
// Keep the full key order: scalar owner equalities let PostgreSQL elide user_id
// from ordering and choose a tenant/set scan with unbounded user filtering.
// recoverySetSQL's subject index supports both C-collated bounds and this order.
const userAnonymizeRecoverySetPageSQL = `SELECT set_id,row_version::text,state,code_count
 FROM identity_mfa.recovery_sets
 WHERE (tenant_id,user_id,set_id)>($1::text COLLATE "C",$2::text COLLATE "C",$3::text COLLATE "C")
 AND (tenant_id,user_id)<=($1::text COLLATE "C",$2::text COLLATE "C")
 ORDER BY tenant_id,user_id,set_id LIMIT 2 FOR UPDATE`

const userAnonymizeRecoveryCodeRowsSQL = `SELECT code_index,digest IS NOT NULL
 FROM identity_mfa.recovery_codes WHERE tenant_id=$1 AND set_id=$2
 ORDER BY code_index LIMIT 65 FOR UPDATE`

const userAnonymizeRecoveryRetireSQL = `UPDATE identity_mfa.recovery_sets SET state=3,row_version=row_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND set_id=$3 AND row_version=$4::text::numeric
 AND state=$5 AND row_version<18446744073709551615`

const userAnonymizeRecoveryEraseSQL = `UPDATE identity_mfa.recovery_codes c SET digest=NULL
 FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.set_id=c.set_id
 AND s.tenant_id=$1 AND s.user_id=$2 AND s.set_id=$3 AND s.state=3 AND c.digest IS NOT NULL`

const userAnonymizeRecoveryAuthoritySQL = `UPDATE identity_mfa.factor_authorities SET version=version+1
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND active_factors=$4::integer
 AND version<18446744073709551615`
