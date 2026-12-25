package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPEnrollmentOutputPage selects a retained native TOTP factor
// prefix, including other creation purposes. Start with an empty AfterFactorID;
// retain the returned cursor only after caller commit. Limit must be 1..64.
type UserAnonymizeTOTPEnrollmentOutputPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps retained factor identity out of diagnostics.
func (UserAnonymizeTOTPEnrollmentOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPEnrollmentOutputPage(redacted)"))
}

// UserAnonymizeOTPEnrollmentOutputPage selects a retained native OTP factor
// prefix, including other creation purposes. Start with an empty AfterFactorID;
// retain the returned cursor only after caller commit. Limit must be 1..64.
type UserAnonymizeOTPEnrollmentOutputPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps retained factor identity out of diagnostics.
func (UserAnonymizeOTPEnrollmentOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeOTPEnrollmentOutputPage(redacted)"))
}

// UserAnonymizeEnrollmentOutputPageResult describes provisional local work.
// Examined counts retained factors, not matching enrollments. Staged includes
// exact already-disposed retries. Held discloses no cursor or observed state.
// More=false ends this traversal, not MFA cleanup or acknowledgement. Counts
// and cursors are trusted dispatch state, never proof that earlier pages
// committed. An empty page has an empty NextFactorID.
type UserAnonymizeEnrollmentOutputPageResult struct {
	Held, More       bool
	Examined, Staged uint16
	NextFactorID     string
}

// Format keeps retained factor identity and page state out of diagnostics.
func (UserAnonymizeEnrollmentOutputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeEnrollmentOutputPageResult(redacted)"))
}

// UserAnonymizeRecoveryRegenerationOutputPage selects a retained recovery-set
// prefix, including enrollment and replacement sets. Start with an empty
// AfterSetID; retain the returned cursor only after caller commit. Limit must
// be 1..64. It does not select or erase recovery codes.
type UserAnonymizeRecoveryRegenerationOutputPage struct {
	AfterSetID string
	Limit      uint16
}

// Format keeps retained set identity out of diagnostics.
func (UserAnonymizeRecoveryRegenerationOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeRecoveryRegenerationOutputPage(redacted)"))
}

// UserAnonymizeRecoveryRegenerationOutputPageResult describes provisional local
// work. Examined counts retained sets, not matching regenerations. Staged
// includes exact already-disposed retries. Held discloses no cursor or observed
// state. More=false ends only this traversal, never MFA cleanup or
// acknowledgement. Counts and cursors do not prove earlier pages committed.
// An empty page has an empty NextSetID.
type UserAnonymizeRecoveryRegenerationOutputPageResult struct {
	Held, More       bool
	Examined, Staged uint16
	NextSetID        string
}

// Format keeps retained set identity and page state out of diagnostics.
func (UserAnonymizeRecoveryRegenerationOutputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeRecoveryRegenerationOutputPageResult(redacted)"))
}

// EraseUserAnonymizeTOTPEnrollmentOutputPage admits the committed anonymization
// generation and frozen identity/mfa contract before reading native origins.
// Each exact enrollment candidate is dispatched to the public kernel TOTP
// owner in the same borrowed primary transaction. Active, revoked and pending
// factor origins remain discoverable. Other methods and purposes are untouched.
// Enrollment discovery needs no optional factor replacement columns.
//
// Install both kernel TOTP enrollment output-disposal migration phases and
// upgrade original replay readers before activation. The existing native
// subject/factor index bounds the read to Limit+1 origins, not Limit matches.
// Supply a finite context and roll back every error; no partial progress is
// returned. The caller owns commit, retry, retention, dispatch and readiness.
// No output, original-command binding, acknowledgement or terminalization is
// exposed. Holds return before native origins or disposal schema are inspected.
func EraseUserAnonymizeTOTPEnrollmentOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeTOTPEnrollmentOutputPage) (UserAnonymizeEnrollmentOutputPageResult, error) {
	prefix, err := admitUserAnonymizeGeneratedOutputPage(ctx, tx, scope, selection, page.AfterFactorID, page.Limit, userAnonymizeTOTPEnrollmentOutputPageSQL, "identity.mfa.enable")
	if err != nil {
		return UserAnonymizeEnrollmentOutputPageResult{}, err
	}
	result := UserAnonymizeEnrollmentOutputPageResult{Held: prefix.held, More: prefix.more, Examined: uint16(len(prefix.origins)), NextFactorID: prefix.next}
	if result.Held {
		return result, nil
	}
	for _, origin := range prefix.origins {
		if origin.original == "" {
			continue
		}
		staged, err := kernel.StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeTOTPEnrollmentOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return UserAnonymizeEnrollmentOutputPageResult{}, err
		}
		if staged.Status != kernel.UserAnonymizeTOTPEnrollmentOutputStaged {
			return UserAnonymizeEnrollmentOutputPageResult{}, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return UserAnonymizeEnrollmentOutputPageResult{}, err
	}
	return result, nil
}

// EraseUserAnonymizeOTPEnrollmentOutputPage has the same transaction, bounded
// prefix and hold contract as EraseUserAnonymizeTOTPEnrollmentOutputPage, but
// traverses only native OTP origins and calls only the public kernel OTP owner.
// Install both kernel OTP enrollment output-disposal phases, preserving the
// TOTP guard, and upgrade original replay readers before activation. It does
// not need optional OTP replacement history. No MFA acknowledgement or account
// completion is granted; return every error through caller rollback.
func EraseUserAnonymizeOTPEnrollmentOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeOTPEnrollmentOutputPage) (UserAnonymizeEnrollmentOutputPageResult, error) {
	prefix, err := admitUserAnonymizeGeneratedOutputPage(ctx, tx, scope, selection, page.AfterFactorID, page.Limit, userAnonymizeOTPEnrollmentOutputPageSQL, "identity.mfa.enable")
	if err != nil {
		return UserAnonymizeEnrollmentOutputPageResult{}, err
	}
	result := UserAnonymizeEnrollmentOutputPageResult{Held: prefix.held, More: prefix.more, Examined: uint16(len(prefix.origins)), NextFactorID: prefix.next}
	if result.Held {
		return result, nil
	}
	for _, origin := range prefix.origins {
		if origin.original == "" {
			continue
		}
		staged, err := kernel.StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeOTPEnrollmentOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return UserAnonymizeEnrollmentOutputPageResult{}, err
		}
		if staged.Status != kernel.UserAnonymizeOTPEnrollmentOutputStaged {
			return UserAnonymizeEnrollmentOutputPageResult{}, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return UserAnonymizeEnrollmentOutputPageResult{}, err
	}
	return result, nil
}

// EraseUserAnonymizeRecoveryRegenerationOutputPage has the same admitted
// borrowed-transaction and hold contract as the enrollment pages, but traverses
// retained recovery-set creation origins. Only the exact public kernel
// regeneration owner stages disposal; enrollment/replacement output and code
// history are untouched. The existing native subject/set index bounds reads to
// Limit+1 retained sets before filtering their creation purpose.
//
// Install both kernel regeneration output-disposal migration phases and upgrade
// original replay readers before activation. Supply a finite context and roll
// back every error. No output, original-command binding, acknowledgement or
// account completion is exposed; cursors are retained only after caller commit.
func EraseUserAnonymizeRecoveryRegenerationOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeRecoveryRegenerationOutputPage) (UserAnonymizeRecoveryRegenerationOutputPageResult, error) {
	prefix, err := admitUserAnonymizeGeneratedOutputPage(ctx, tx, scope, selection, page.AfterSetID, page.Limit, userAnonymizeRecoveryRegenerationOutputPageSQL, "identity.mfa.recovery-regenerate")
	if err != nil {
		return UserAnonymizeRecoveryRegenerationOutputPageResult{}, err
	}
	result := UserAnonymizeRecoveryRegenerationOutputPageResult{Held: prefix.held, More: prefix.more, Examined: uint16(len(prefix.origins)), NextSetID: prefix.next}
	if result.Held {
		return result, nil
	}
	for _, origin := range prefix.origins {
		if origin.original == "" {
			continue
		}
		staged, err := kernel.StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeRecoveryRegenerationOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return UserAnonymizeRecoveryRegenerationOutputPageResult{}, err
		}
		if staged.Status != kernel.UserAnonymizeRecoveryRegenerationOutputStaged {
			return UserAnonymizeRecoveryRegenerationOutputPageResult{}, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return UserAnonymizeRecoveryRegenerationOutputPageResult{}, err
	}
	return result, nil
}

type userAnonymizeGeneratedOutputOrigin struct {
	id       string
	original identity.CommandID
}

type userAnonymizeGeneratedOutputPrefix struct {
	held, more bool
	next       string
	origins    []userAnonymizeGeneratedOutputOrigin
}

func admitUserAnonymizeGeneratedOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after string, limit uint16, query, purpose string) (userAnonymizeGeneratedOutputPrefix, error) {
	var zero userAnonymizeGeneratedOutputPrefix
	invalid := identity.InvalidInputError{Field: "user_anonymize_generated_output_page"}
	if ctx == nil || selection.ID != "identity/mfa" || limit == 0 || limit > 64 {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if after != "" {
		if _, err := identity.ParseCommandID(after); err != nil {
			return zero, invalid
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return userAnonymizeGeneratedOutputPrefix{held: true}, nil
	}
	origins, err := readUserAnonymizeGeneratedOutputOrigins(ctx, tx, scope, after, limit, query, purpose)
	if err != nil {
		return zero, err
	}
	prefix := userAnonymizeGeneratedOutputPrefix{more: len(origins) > int(limit)}
	if prefix.more {
		origins = origins[:limit]
	}
	prefix.origins = origins
	if len(origins) != 0 {
		prefix.next = origins[len(origins)-1].id
	}
	return prefix, nil
}

func readUserAnonymizeGeneratedOutputOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after string, limit uint16, query, purpose string) ([]userAnonymizeGeneratedOutputOrigin, error) {
	rows, err := tx.Query(ctx, query, string(scope.TenantID), string(scope.UserID), after, int32(limit)+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	origins := make([]userAnonymizeGeneratedOutputOrigin, 0, int(limit)+1)
	previous := after
	for rows.Next() {
		var origin userAnonymizeGeneratedOutputOrigin
		var command []byte
		var createdPurpose string
		if err := rows.Scan(&origin.id, &command, &createdPurpose); err != nil {
			return nil, err
		}
		_, idErr := identity.ParseCommandID(origin.id)
		if idErr != nil || origin.id <= previous || len(command) != 16 || len(origins) == int(limit)+1 {
			return nil, identity.UnavailableError{}
		}
		if createdPurpose == purpose {
			origin.original = identity.CommandID(base64.RawURLEncoding.EncodeToString(command))
		}
		origins = append(origins, origin)
		previous = origin.id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return origins, nil
}

// These Limit+1 reads precede purpose filtering: limiting only matching output
// would scan arbitrarily many retained origins. Creation tuples survive native
// material disposal, and the exact kernel erasers validate committed method,
// claim, plan and original receipt. No optional replacement columns are read.
const userAnonymizeTOTPEnrollmentOutputPageSQL = `SELECT factor_id,created_command_id,created_purpose
 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer`

const userAnonymizeOTPEnrollmentOutputPageSQL = `SELECT factor_id,created_command_id,created_purpose
 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer`

const userAnonymizeRecoveryRegenerationOutputPageSQL = `SELECT set_id,created_command_id,created_purpose
 FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 AND set_id>$3
 ORDER BY set_id LIMIT $4::integer`
