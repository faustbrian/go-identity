package mfapostgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSecurityKeyPage bounds one security-key mapping disposal.
// Limit must be 1..64. Disposed rows leave the table, so no cursor is needed.
type UserAnonymizeSecurityKeyPage struct {
	Limit uint16
}

// UserAnonymizeSecurityKeyPageResult describes provisional local effects only.
// The caller owns commit/rollback. Held means no mapping was read or removed.
// More=false means no confirmed or pending mapping of the subject remains.
type UserAnonymizeSecurityKeyPageResult struct {
	Held, More bool
	Erased     uint16
}

// Format keeps page state out of diagnostics.
func (UserAnonymizeSecurityKeyPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeSecurityKeyPageResult(redacted)"))
}

// EraseUserAnonymizeSecurityKeyPage borrows the caller's primary transaction and
// admits the exact committed anonymization generation, frozen identity/mfa
// contract and current legal hold. A held subject is untouched. A released page
// removes up to Limit confirmed security-key mappings with their enrollment
// rows, advancing the factor generation once and subtracting the removed active
// factors. The last page also removes every pending enrollment. Factor
// references remain, as with an administrative MFA reset.
//
// The mappings hold the credential ID and WebAuthn user handle; the credential
// itself belongs to identity/webauthn and is not touched. A deployment without
// the security-key schema has no mapping and returns an empty result.
// No acknowledgement, terminal disposition or whole-MFA completion is granted.
func EraseUserAnonymizeSecurityKeyPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeSecurityKeyPage) (UserAnonymizeSecurityKeyPageResult, error) {
	var zero UserAnonymizeSecurityKeyPageResult
	if ctx == nil || tx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_security_key_page"}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeSecurityKeyPageResult{Held: true}, nil
	}
	installed, err := userAnonymizeSecurityKeyInstalled(ctx, tx)
	if err != nil || !installed {
		return zero, err
	}
	return eraseUserAnonymizeSecurityKeyPage(ctx, tx, scope, page)
}

func userAnonymizeSecurityKeyInstalled(ctx context.Context, tx pgx.Tx) (bool, error) {
	var enrollments, factors bool
	if err := tx.QueryRow(ctx, userAnonymizeSecurityKeyInstalledSQL).Scan(&enrollments, &factors); err != nil {
		return false, err
	}
	// Confirmed mappings reference enrollments, so the reverse is a damaged
	// schema rather than a smaller installation.
	if factors && !enrollments {
		return false, identity.UnavailableError{}
	}
	return enrollments, nil
}

func eraseUserAnonymizeSecurityKeyPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeSecurityKeyPage) (UserAnonymizeSecurityKeyPageResult, error) {
	var zero UserAnonymizeSecurityKeyPageResult
	tenant, user := string(scope.TenantID), string(scope.UserID)
	var version string
	var active int32
	err := tx.QueryRow(ctx, userAnonymizeFactorRootSQL, tenant, user).Scan(&version, &active)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(ctx) == nil {
		// Security-key rows reference this authority. Its complete absence is
		// factorless, not permission to initialize a replacement authority.
		return zero, nil
	}
	if err != nil {
		return zero, err
	}
	if err := validatePrivacyTOTPExportAuthority(version, active); err != nil {
		return zero, err
	}
	factors, err := lockUserAnonymizeSecurityKeyFactors(ctx, tx, tenant, user, page.Limit)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeSecurityKeyPageResult{More: len(factors) > int(page.Limit)}
	if result.More {
		factors = factors[:page.Limit]
	}
	removed := int32(len(factors))
	if removed != 0 && (version == "18446744073709551615" || removed > active) {
		return zero, identity.ForbiddenError{}
	}
	for _, factor := range factors {
		for _, sql := range []string{userAnonymizeSecurityKeyFactorDeleteSQL, userAnonymizeSecurityKeyEnrollmentDeleteSQL} {
			tag, err := tx.Exec(ctx, sql, tenant, user, factor)
			if err != nil {
				return zero, err
			}
			if tag.RowsAffected() != 1 {
				return zero, identity.ConflictError{}
			}
		}
	}
	if removed != 0 {
		tag, err := tx.Exec(ctx, userAnonymizeSecurityKeyAuthoritySQL, tenant, user, version, active, removed)
		if err != nil {
			return zero, err
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	}
	if !result.More {
		// The authority row is locked above and every pending writer locks it
		// first, so no pending row can be added or confirmed concurrently.
		if _, err := tx.Exec(ctx, userAnonymizeSecurityKeyPendingDeleteSQL, tenant, user); err != nil {
			return zero, err
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	result.Erased = uint16(removed)
	return result, nil
}

func lockUserAnonymizeSecurityKeyFactors(ctx context.Context, tx pgx.Tx, tenant, user string, limit uint16) ([]string, error) {
	rows, err := tx.Query(ctx, userAnonymizeSecurityKeyFactorPageSQL, tenant, user, strconv.Itoa(int(limit)+1))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	factors := make([]string, 0, int(limit)+1)
	previous := ""
	for rows.Next() {
		var factor string
		if err := rows.Scan(&factor); err != nil {
			return nil, err
		}
		if _, err := identity.ParseCommandID(factor); err != nil || factor <= previous || len(factors) == int(limit)+1 {
			return nil, identity.UnavailableError{}
		}
		factors = append(factors, factor)
		previous = factor
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return factors, nil
}

const userAnonymizeSecurityKeyInstalledSQL = `SELECT pg_catalog.to_regclass('identity_mfa.security_key_enrollments') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.security_key_factors') IS NOT NULL`

const userAnonymizeSecurityKeyFactorPageSQL = `SELECT f.factor_id FROM identity_mfa.security_key_factors f
 JOIN identity_mfa.security_key_enrollments e USING(tenant_id,user_id,factor_id)
 WHERE f.tenant_id=$1 AND f.user_id=$2 ORDER BY f.factor_id LIMIT $3::integer FOR UPDATE OF f,e`

const userAnonymizeSecurityKeyFactorDeleteSQL = `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`

const userAnonymizeSecurityKeyEnrollmentDeleteSQL = `DELETE FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`

const userAnonymizeSecurityKeyPendingDeleteSQL = `DELETE FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id=$1 AND e.user_id=$2
 AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id)`

const userAnonymizeSecurityKeyAuthoritySQL = `UPDATE identity_mfa.factor_authorities
 SET version=version+1,active_factors=active_factors-$5::integer
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND active_factors=$4::integer
 AND version<18446744073709551615 AND active_factors>=$5::integer`
