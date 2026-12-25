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

// UserAnonymizeTOTPFactorPage selects a finite native TOTP partition. Start
// with an empty AfterFactorID, then retain NextFactorID after caller commit.
// Limit must be 1..64. Cursor values are trusted dispatch state, not evidence
// that an earlier page ran or that the MFA consumer is complete.
type UserAnonymizeTOTPFactorPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps the retained cursor out of diagnostics.
func (UserAnonymizeTOTPFactorPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPFactorPage(redacted)"))
}

// UserAnonymizeTOTPFactorPageResult describes provisional local effects only.
// The caller owns commit/rollback. Held means no material was read or erased;
// NextFactorID is empty on an empty page. More=false ends this TOTP traversal,
// not MFA cleanup: recovery, continuation and enrollment-output custody remain.
type UserAnonymizeTOTPFactorPageResult struct {
	Held, More       bool
	Examined, Erased uint16
	NextFactorID     string
}

// Format keeps factor identity and page state out of diagnostics.
func (UserAnonymizeTOTPFactorPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPFactorPageResult(redacted)"))
}

// EraseUserAnonymizeTOTPFactorPage borrows the caller's primary transaction and
// admits the exact committed anonymization generation, frozen identity/mfa
// contract and current legal hold. A held subject is untouched. Released pages
// revoke native TOTP factors and erase only encrypted_secret, last_step and
// the management label when installed, preserving retained identity/history and
// other methods/subjects.
// Each changed row advances row_version; a changed page advances the factor
// generation once and subtracts only its revoked active TOTP count. Exhausted
// versions deny before erasure. Already-safe rows and empty pages are unchanged.
//
// Install native TOTP and recovery migrations; management metadata is optional.
// The existing (tenant_id,user_id,factor_id) unique index owns ordered traversal;
// historical rows are visited rather than filtered by unindexed material.
// The caller supplies a finite context, returns every error through rollback,
// and owns dispatch, transactions and retention policy. No acknowledgement,
// terminal disposition, whole-MFA completion or authentication is granted.
func EraseUserAnonymizeTOTPFactorPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeTOTPFactorPage) (UserAnonymizeTOTPFactorPageResult, error) {
	var zero UserAnonymizeTOTPFactorPageResult
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_totp_factor_page"}
	}
	if page.AfterFactorID != "" {
		if _, err := identity.ParseCommandID(page.AfterFactorID); err != nil {
			return zero, identity.InvalidInputError{Field: "user_anonymize_totp_factor_page"}
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeTOTPFactorPageResult{Held: true}, nil
	}
	return eraseUserAnonymizeTOTPFactorPage(ctx, tx, scope, page)
}

func eraseUserAnonymizeTOTPFactorPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeTOTPFactorPage) (UserAnonymizeTOTPFactorPageResult, error) {
	var zero UserAnonymizeTOTPFactorPageResult
	tenant, user := string(scope.TenantID), string(scope.UserID)
	var version string
	var active int32
	err := tx.QueryRow(ctx, userAnonymizeFactorRootSQL, tenant, user).Scan(&version, &active)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(ctx) == nil {
		// Native TOTP rows reference this authority. Its complete absence is
		// factorless, not permission to initialize a replacement authority.
		return zero, nil
	}
	if err != nil {
		return zero, err
	}
	if err := validatePrivacyTOTPExportAuthority(version, active); err != nil {
		return zero, err
	}
	hasLabel, err := userAnonymizeFactorHasLabel(ctx, tx, userAnonymizeTOTPFactorTable)
	if err != nil {
		return zero, err
	}
	pageSQL, eraseSQL := userAnonymizeTOTPFactorPageWithoutLabelSQL, userAnonymizeTOTPFactorEraseWithoutLabelSQL
	if hasLabel {
		pageSQL, eraseSQL = userAnonymizeTOTPFactorPageSQL, userAnonymizeTOTPFactorEraseSQL
	}
	rows, err := tx.Query(ctx, pageSQL, tenant, user, page.AfterFactorID, int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	selected, err := readUserAnonymizeTOTPFactorPage(rows, page)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeTOTPFactorPageResult{More: len(selected) > int(page.Limit)}
	if result.More {
		selected = selected[:page.Limit]
	}
	var revoked int32
	for _, factor := range selected {
		if !factor.material {
			continue
		}
		if factor.version == math.MaxUint64 {
			return zero, identity.ForbiddenError{}
		}
		result.Erased++
		if factor.state == 2 {
			revoked++
		}
	}
	if result.Erased != 0 && (version == "18446744073709551615" || revoked > active) {
		return zero, identity.ForbiddenError{}
	}
	for _, factor := range selected {
		if !factor.material {
			continue
		}
		tag, err := tx.Exec(ctx, eraseSQL, tenant, user, factor.id,
			strconv.FormatUint(factor.version, 10), factor.state)
		if err != nil {
			return zero, err
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	}
	if result.Erased != 0 {
		tag, err := tx.Exec(ctx, userAnonymizeTOTPFactorAuthoritySQL, tenant, user, version, active, revoked)
		if err != nil {
			return zero, err
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	result.Examined = uint16(len(selected))
	if len(selected) != 0 {
		result.NextFactorID = selected[len(selected)-1].id
	}
	return result, nil
}

type userAnonymizeTOTPFactorRow struct {
	id       string
	version  uint64
	state    int16
	material bool
}

func readUserAnonymizeTOTPFactorPage(rows pgx.Rows, page UserAnonymizeTOTPFactorPage) ([]userAnonymizeTOTPFactorRow, error) {
	defer rows.Close()
	selected := make([]userAnonymizeTOTPFactorRow, 0, int(page.Limit)+1)
	previous := page.AfterFactorID
	for rows.Next() {
		var factor userAnonymizeTOTPFactorRow
		var version string
		if err := rows.Scan(&factor.id, &version, &factor.state, &factor.material); err != nil {
			return nil, err
		}
		parsed, err := strconv.ParseUint(version, 10, 64)
		_, idErr := identity.ParseCommandID(factor.id)
		if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != version || idErr != nil ||
			factor.id <= previous || factor.state < 1 || factor.state > 3 || len(selected) == int(page.Limit)+1 {
			return nil, identity.UnavailableError{}
		}
		factor.version = parsed
		selected = append(selected, factor)
		previous = factor.id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

// Retained history is intentionally not excluded by a material predicate: the
// native subject/factor unique index bounds ordered work even after erasure.
const userAnonymizeTOTPFactorMaterialSQL = `state<>3 OR encrypted_secret IS NOT NULL OR last_step IS NOT NULL`

const userAnonymizeTOTPFactorPageSQL = `SELECT factor_id,row_version::text,state,
 (` + userAnonymizeTOTPFactorMaterialSQL + ` OR label<>'')` + userAnonymizeTOTPFactorPageBoundsSQL

const userAnonymizeTOTPFactorPageWithoutLabelSQL = `SELECT factor_id,row_version::text,state,
 (` + userAnonymizeTOTPFactorMaterialSQL + `)` + userAnonymizeTOTPFactorPageBoundsSQL

const userAnonymizeTOTPFactorPageBoundsSQL = ` FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer FOR UPDATE`

// Match factor_management_phase's native revocation grammar without touching
// its proof/session/recovery owners; anonymization already fences the account.
const userAnonymizeTOTPFactorEraseSQL = `UPDATE identity_mfa.totp_factors
 SET state=3,encrypted_secret=NULL,last_step=NULL,label='',row_version=row_version+1` + userAnonymizeTOTPFactorErasePredicateSQL

const userAnonymizeTOTPFactorEraseWithoutLabelSQL = `UPDATE identity_mfa.totp_factors
 SET state=3,encrypted_secret=NULL,last_step=NULL,row_version=row_version+1` + userAnonymizeTOTPFactorErasePredicateSQL

const userAnonymizeTOTPFactorErasePredicateSQL = ` WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND row_version=$4::text::numeric
 AND state=$5 AND row_version<18446744073709551615`

const userAnonymizeTOTPFactorAuthoritySQL = `UPDATE identity_mfa.factor_authorities
 SET version=version+1,active_factors=active_factors-$5::integer
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND active_factors=$4::integer
 AND version<18446744073709551615 AND active_factors>=$5::integer`
