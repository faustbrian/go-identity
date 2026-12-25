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

// UserAnonymizeOTPFactorPage selects a finite native OTP-factor partition.
// Begin with an empty AfterFactorID and retain NextFactorID after caller commit.
// Limit must be 1..64. The cursor is trusted dispatch state, not evidence that
// an earlier page ran or that the MFA consumer is complete.
type UserAnonymizeOTPFactorPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps the retained cursor out of diagnostics.
func (UserAnonymizeOTPFactorPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeOTPFactorPage(redacted)"))
}

// UserAnonymizeOTPFactorPageResult describes provisional local effects only.
// The caller owns commit/rollback. Held means no factor material was read or
// erased; NextFactorID is empty on an empty page. More=false ends this native
// OTP-factor traversal, not MFA cleanup or challenge/proof/output retention.
type UserAnonymizeOTPFactorPageResult struct {
	Held, More       bool
	Examined, Erased uint16
	NextFactorID     string
}

// Format keeps factor identity and page state out of diagnostics.
func (UserAnonymizeOTPFactorPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeOTPFactorPageResult(redacted)"))
}

// EraseUserAnonymizeOTPFactorPage borrows the caller's primary transaction and
// admits the exact committed anonymization generation, frozen identity/mfa
// contract and current legal hold. Held subjects are untouched. Released pages
// revoke native OTP factors and clear identifier_id, identifier_version,
// verification_version and any installed label, preserving original creation,
// send and activation evidence, immutable factor references and other methods/subjects.
// Each changed row advances row_version; a changed page advances the shared
// factor generation once and subtracts only its revoked confirmed-factor count.
// Exhausted versions deny before erasure; safe historical rows are unchanged.
//
// Install native OTP-factor history; OTP management metadata is optional. The
// existing (tenant_id,user_id,factor_id) unique index owns ordered keyset traversal;
// historical rows are visited rather than filtered by unindexed material.
// The caller supplies a finite context, returns every error through rollback,
// and owns dispatch, transactions and retention policy. No acknowledgement,
// terminal disposition, whole-MFA completion or authentication is granted.
func EraseUserAnonymizeOTPFactorPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeOTPFactorPage) (UserAnonymizeOTPFactorPageResult, error) {
	var zero UserAnonymizeOTPFactorPageResult
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_otp_factor_page"}
	}
	if page.AfterFactorID != "" {
		if _, err := identity.ParseCommandID(page.AfterFactorID); err != nil {
			return zero, identity.InvalidInputError{Field: "user_anonymize_otp_factor_page"}
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeOTPFactorPageResult{Held: true}, nil
	}
	return eraseUserAnonymizeOTPFactorPage(ctx, tx, scope, page)
}

func eraseUserAnonymizeOTPFactorPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeOTPFactorPage) (UserAnonymizeOTPFactorPageResult, error) {
	var zero UserAnonymizeOTPFactorPageResult
	tenant, user := string(scope.TenantID), string(scope.UserID)
	var version string
	var active int32
	err := tx.QueryRow(ctx, userAnonymizeFactorRootSQL, tenant, user).Scan(&version, &active)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(ctx) == nil {
		// Native OTP rows reference this authority through factor_references.
		// Its absence is factorless, not permission to create new authority.
		return zero, nil
	}
	if err != nil {
		return zero, err
	}
	if err := validatePrivacyTOTPExportAuthority(version, active); err != nil {
		return zero, err
	}
	hasLabel, err := userAnonymizeFactorHasLabel(ctx, tx, userAnonymizeOTPFactorTable)
	if err != nil {
		return zero, err
	}
	pageSQL, eraseSQL := userAnonymizeOTPFactorPageWithoutLabelSQL, userAnonymizeOTPFactorEraseWithoutLabelSQL
	if hasLabel {
		pageSQL, eraseSQL = userAnonymizeOTPFactorPageSQL, userAnonymizeOTPFactorEraseSQL
	}
	rows, err := tx.Query(ctx, pageSQL, tenant, user, page.AfterFactorID, int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	selected, err := readUserAnonymizeOTPFactorPage(rows, page)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeOTPFactorPageResult{More: len(selected) > int(page.Limit)}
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
		tag, err := tx.Exec(ctx, userAnonymizeOTPFactorAuthoritySQL, tenant, user, version, active, revoked)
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

type userAnonymizeOTPFactorRow struct {
	id       string
	version  uint64
	state    int16
	material bool
}

func readUserAnonymizeOTPFactorPage(rows pgx.Rows, page UserAnonymizeOTPFactorPage) ([]userAnonymizeOTPFactorRow, error) {
	defer rows.Close()
	selected := make([]userAnonymizeOTPFactorRow, 0, int(page.Limit)+1)
	previous := page.AfterFactorID
	for rows.Next() {
		var factor userAnonymizeOTPFactorRow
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

// Retained history is not excluded by a material predicate: otpFactorSQL's
// native subject/factor unique index bounds ordered work after erasure too.
const userAnonymizeOTPFactorMaterialSQL = `state<>3 OR identifier_id IS NOT NULL OR identifier_version IS NOT NULL OR verification_version IS NOT NULL`

const userAnonymizeOTPFactorPageSQL = `SELECT factor_id,row_version::text,state,
 (` + userAnonymizeOTPFactorMaterialSQL + ` OR label<>'')` + userAnonymizeOTPFactorPageFromSQL

const userAnonymizeOTPFactorPageWithoutLabelSQL = `SELECT factor_id,row_version::text,state,
 (` + userAnonymizeOTPFactorMaterialSQL + `)` + userAnonymizeOTPFactorPageFromSQL

const userAnonymizeOTPFactorPageFromSQL = `
 FROM identity_mfa.otp_factors
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer FOR UPDATE`

// Match native OTP revocation's recipient grammar without changing original
// command/send/activation attribution or the separate challenge/proof owners.
const userAnonymizeOTPFactorEraseSQL = `UPDATE identity_mfa.otp_factors
 SET state=3,identifier_id=NULL,identifier_version=NULL,verification_version=NULL,label='',row_version=row_version+1` + userAnonymizeOTPFactorEraseWhereSQL

const userAnonymizeOTPFactorEraseWithoutLabelSQL = `UPDATE identity_mfa.otp_factors
 SET state=3,identifier_id=NULL,identifier_version=NULL,verification_version=NULL,row_version=row_version+1` + userAnonymizeOTPFactorEraseWhereSQL

const userAnonymizeOTPFactorEraseWhereSQL = `
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND row_version=$4::text::numeric
 AND state=$5 AND row_version<18446744073709551615`

const userAnonymizeOTPFactorAuthoritySQL = `UPDATE identity_mfa.factor_authorities
 SET version=version+1,active_factors=active_factors-$5::integer
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND active_factors=$4::integer
 AND version<18446744073709551615 AND active_factors>=$5::integer`
