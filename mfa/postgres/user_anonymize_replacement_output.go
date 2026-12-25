package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPReplacementOutputPage selects a retained native TOTP factor
// prefix, including nonreplacement origins. Start with an empty AfterFactorID;
// retain the returned cursor only after caller commit. Limit must be 1..64.
type UserAnonymizeTOTPReplacementOutputPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps retained factor identity out of diagnostics.
func (UserAnonymizeTOTPReplacementOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPReplacementOutputPage(redacted)"))
}

// UserAnonymizeOTPReplacementOutputPage selects a retained native OTP factor
// prefix, including nonreplacement origins. Start with an empty AfterFactorID;
// retain the returned cursor only after caller commit. Limit must be 1..64.
type UserAnonymizeOTPReplacementOutputPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps retained factor identity out of diagnostics.
func (UserAnonymizeOTPReplacementOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeOTPReplacementOutputPage(redacted)"))
}

// UserAnonymizeReplacementOutputPageResult describes provisional local work.
// Examined counts retained factors, not matching replacements. Staged includes
// exact already-disposed retries, not only physical changes. Held discloses no
// cursor or observed state. More=false ends this traversal, not MFA cleanup or
// acknowledgement. Cursor and counts are trusted dispatch state, never proof
// that earlier pages committed. An empty page has an empty NextFactorID.
type UserAnonymizeReplacementOutputPageResult struct {
	Held, More       bool
	Examined, Staged uint16
	NextFactorID     string
}

// Format keeps retained factor identity and page state out of diagnostics.
func (UserAnonymizeReplacementOutputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeReplacementOutputPageResult(redacted)"))
}

// EraseUserAnonymizeTOTPReplacementOutputPage admits the committed anonymization
// generation and frozen identity/mfa contract before reading native origins.
// Each exact replacement candidate is dispatched to the public kernel TOTP
// owner in the same borrowed primary transaction. Current factor state is not
// authority: active and revoked successors retain their original lineage.
// Other methods, enrollment outputs and unrelated command custody are untouched.
//
// Install native TOTP replacement history and both kernel TOTP output-disposal
// migration phases; upgrade original replay readers before activation. The
// subject/factor unique index bounds reads to Limit+1 origins, not Limit matches.
// Supply a finite context and roll back every error; no partial progress is
// returned. The caller owns commit, retry, retention, dispatch and readiness.
// No output, original-command binding, acknowledgement or terminalization is
// exposed. Holds return before optional schema is inspected.
func EraseUserAnonymizeTOTPReplacementOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeTOTPReplacementOutputPage) (UserAnonymizeReplacementOutputPageResult, error) {
	result, origins, err := admitUserAnonymizeReplacementOutputPage(ctx, tx, scope, selection, page.AfterFactorID, page.Limit, userAnonymizeTOTPReplacementOutputPageSQL)
	if err != nil || result.Held {
		return result, err
	}
	for _, origin := range origins {
		if origin.original == "" {
			continue
		}
		staged, err := kernel.StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeTOTPReplacementOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return UserAnonymizeReplacementOutputPageResult{}, err
		}
		if staged.Status != kernel.UserAnonymizeTOTPReplacementOutputStaged {
			return UserAnonymizeReplacementOutputPageResult{}, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return UserAnonymizeReplacementOutputPageResult{}, err
	}
	return result, nil
}

// EraseUserAnonymizeOTPReplacementOutputPage has the same transaction, bounded
// prefix and hold contract as EraseUserAnonymizeTOTPReplacementOutputPage, but
// traverses only native OTP origins and calls only the public kernel OTP owner.
// Install native OTP replacement history and both kernel OTP output-disposal
// migration phases, preserving the TOTP guard, and upgrade original replay
// readers before activation. No MFA acknowledgement or account completion is
// granted; return every error through caller rollback.
func EraseUserAnonymizeOTPReplacementOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeOTPReplacementOutputPage) (UserAnonymizeReplacementOutputPageResult, error) {
	result, origins, err := admitUserAnonymizeReplacementOutputPage(ctx, tx, scope, selection, page.AfterFactorID, page.Limit, userAnonymizeOTPReplacementOutputPageSQL)
	if err != nil || result.Held {
		return result, err
	}
	for _, origin := range origins {
		if origin.original == "" {
			continue
		}
		staged, err := kernel.StageUserAnonymizeOTPReplacementOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeOTPReplacementOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return UserAnonymizeReplacementOutputPageResult{}, err
		}
		if staged.Status != kernel.UserAnonymizeOTPReplacementOutputStaged {
			return UserAnonymizeReplacementOutputPageResult{}, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return UserAnonymizeReplacementOutputPageResult{}, err
	}
	return result, nil
}

func admitUserAnonymizeReplacementOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after string, limit uint16, query string) (UserAnonymizeReplacementOutputPageResult, []userAnonymizeReplacementOutputOrigin, error) {
	var zero UserAnonymizeReplacementOutputPageResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_replacement_output_page"}
	if ctx == nil || selection.ID != "identity/mfa" || limit == 0 || limit > 64 {
		return zero, nil, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, nil, invalid
	}
	if after != "" {
		if _, err := identity.ParseCommandID(after); err != nil {
			return zero, nil, invalid
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, nil, err
	}
	if admission.Held {
		return UserAnonymizeReplacementOutputPageResult{Held: true}, nil, nil
	}
	origins, err := readUserAnonymizeReplacementOutputOrigins(ctx, tx, scope, after, limit, query)
	if err != nil {
		return zero, nil, err
	}
	result := UserAnonymizeReplacementOutputPageResult{More: len(origins) > int(limit)}
	if result.More {
		origins = origins[:limit]
	}
	result.Examined = uint16(len(origins))
	if len(origins) != 0 {
		result.NextFactorID = origins[len(origins)-1].factor
	}
	return result, origins, nil
}

type userAnonymizeReplacementOutputOrigin struct {
	factor   string
	original identity.CommandID
}

func readUserAnonymizeReplacementOutputOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after string, limit uint16, query string) ([]userAnonymizeReplacementOutputOrigin, error) {
	rows, err := tx.Query(ctx, query, string(scope.TenantID), string(scope.UserID), after, int32(limit)+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	origins := make([]userAnonymizeReplacementOutputOrigin, 0, int(limit)+1)
	previous := after
	for rows.Next() {
		var origin userAnonymizeReplacementOutputOrigin
		var command []byte
		var purpose string
		var predecessor, version *string
		if err := rows.Scan(&origin.factor, &command, &purpose, &predecessor, &version); err != nil {
			return nil, err
		}
		_, factorErr := identity.ParseCommandID(origin.factor)
		if factorErr != nil || origin.factor <= previous || len(command) != 16 || len(origins) == int(limit)+1 {
			return nil, identity.UnavailableError{}
		}
		if predecessor != nil || version != nil {
			if purpose != "identity.mfa.factor-update" || predecessor == nil || version == nil || *predecessor == origin.factor {
				return nil, identity.UnavailableError{}
			}
			_, predecessorErr := identity.ParseCommandID(*predecessor)
			parsed, err := strconv.ParseUint(*version, 10, 64)
			if predecessorErr != nil || err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != *version {
				return nil, identity.UnavailableError{}
			}
			origin.original = identity.CommandID(base64.RawURLEncoding.EncodeToString(command))
		}
		origins = append(origins, origin)
		previous = origin.factor
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return origins, nil
}

// Do not put replacement predicates in WHERE: a limit on matches would scan
// arbitrarily many retained enrollment origins. Native replacement_phase and
// otp_replacement retain the predecessor/creation lineage independently of state;
// the exact kernel owner validates its complete committed effect/proof/recovery.
const userAnonymizeTOTPReplacementOutputPageSQL = `SELECT factor_id,created_command_id,created_purpose,replaces_factor_id,replaces_version::text
 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer`

const userAnonymizeOTPReplacementOutputPageSQL = `SELECT factor_id,created_command_id,created_purpose,replaces_factor_id,replaces_version::text
 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer`
