package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPURIOutputPage selects a retained native TOTP factor prefix,
// including factors whose URI was never revealed. Start with an empty
// AfterFactorID; retain the returned cursor only after caller commit. Limit
// must be 1..64. It selects no enrollment or replacement output.
type UserAnonymizeTOTPURIOutputPage struct {
	AfterFactorID string
	Limit         uint16
}

// Format keeps retained factor identity out of diagnostics.
func (UserAnonymizeTOTPURIOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPURIOutputPage(redacted)"))
}

// UserAnonymizeTOTPURIOutputPageResult describes provisional local work.
// Examined counts retained factors, not matching reveals. Staged includes
// exact already-disposed retries. Held discloses no cursor or observed state.
// More=false ends only this traversal, not MFA cleanup or acknowledgement.
// Counts and cursors do not prove earlier pages committed. An empty page has
// an empty NextFactorID.
type UserAnonymizeTOTPURIOutputPageResult struct {
	Held, More       bool
	Examined, Staged uint16
	NextFactorID     string
}

// Format keeps retained factor identity and page state out of diagnostics.
func (UserAnonymizeTOTPURIOutputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPURIOutputPageResult(redacted)"))
}

// EraseUserAnonymizeTOTPURIOutputPage admits the committed anonymization
// generation and frozen identity/mfa contract before reading native reveal
// origins. It dispatches only exact native URI reveal-command attribution to
// the public kernel URI output owner in the same borrowed primary transaction.
// Enrollment/replacement creation commands are never URI reveal authority.
//
// Install RecoveryMigrationSource's subject index, URIRevealMigrationSource
// and both kernel URI output-disposal phases; upgrade terminal replay readers
// before activation. Historical consumed rows
// without reveal attribution remain non-revealable, but cannot prove disposal:
// encountering one returns ConflictError before dispatching any output in the
// observed prefix. Resolve its history separately; it is not an absent output.
//
// The native subject/factor index bounds the read to Limit+1 retained factors
// before matching, independently of factor state. Holds return before optional
// schema inspection. Supply a finite context and roll back every error; no
// partial progress is returned. The caller owns commit, retry, retention,
// dispatch and readiness. No output, original command, MFA acknowledgement or
// account terminalization is exposed.
func EraseUserAnonymizeTOTPURIOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeTOTPURIOutputPage) (UserAnonymizeTOTPURIOutputPageResult, error) {
	var zero UserAnonymizeTOTPURIOutputPageResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_uri_output_page"}
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if page.AfterFactorID != "" {
		if _, err := identity.ParseCommandID(page.AfterFactorID); err != nil {
			return zero, invalid
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeTOTPURIOutputPageResult{Held: true}, nil
	}
	origins, err := readUserAnonymizeTOTPURIOutputOrigins(ctx, tx, scope, page.AfterFactorID, page.Limit)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeTOTPURIOutputPageResult{More: len(origins) > int(page.Limit)}
	if result.More {
		origins = origins[:page.Limit]
	}
	result.Examined = uint16(len(origins))
	if len(origins) != 0 {
		result.NextFactorID = origins[len(origins)-1].factor
	}
	for _, origin := range origins {
		if origin.original == "" {
			continue
		}
		staged, err := kernel.StageUserAnonymizeTOTPURIOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeTOTPURIOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return zero, err
		}
		if staged.Status != kernel.UserAnonymizeTOTPURIOutputStaged {
			return zero, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type userAnonymizeTOTPURIOutputOrigin struct {
	factor   string
	original identity.CommandID
}

func readUserAnonymizeTOTPURIOutputOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after string, limit uint16) ([]userAnonymizeTOTPURIOutputOrigin, error) {
	rows, err := tx.Query(ctx, userAnonymizeTOTPURIOutputPageSQL, string(scope.TenantID), string(scope.UserID), after, int32(limit)+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	origins := make([]userAnonymizeTOTPURIOutputOrigin, 0, int(limit)+1)
	previous := after
	for rows.Next() {
		var origin userAnonymizeTOTPURIOutputOrigin
		var consumed bool
		var command []byte
		var purpose string
		var before *string
		if err := rows.Scan(&origin.factor, &consumed, &command, &purpose, &before); err != nil {
			return nil, err
		}
		_, factorErr := identity.ParseCommandID(origin.factor)
		if factorErr != nil || origin.factor <= previous || len(origins) == int(limit)+1 || purpose != "identity.mfa.totp-uri" {
			return nil, identity.UnavailableError{}
		}
		if consumed {
			// URIRevealMigrationSource deliberately preserves old consumed
			// markers with NULL attribution. Never reinterpret them as absent.
			if command == nil {
				return nil, identity.ConflictError{}
			}
			if len(command) != 16 || before == nil {
				return nil, identity.UnavailableError{}
			}
			version, err := strconv.ParseUint(*before, 10, 64)
			if err != nil || version == 0 || version == math.MaxUint64 || strconv.FormatUint(version, 10) != *before {
				return nil, identity.UnavailableError{}
			}
			origin.original = identity.CommandID(base64.RawURLEncoding.EncodeToString(command))
		} else if command != nil || before != nil {
			return nil, identity.UnavailableError{}
		}
		origins = append(origins, origin)
		previous = origin.factor
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return origins, nil
}

// Limit the original retained subject prefix before matching reveal attribution.
// Filtering on consumption or command presence would scan unbounded nonmatches
// and would silently exclude legacy consumed rows whose lineage is unknown.
const userAnonymizeTOTPURIOutputPageSQL = `SELECT factor_id,reveal_consumed,reveal_command_id,reveal_purpose,reveal_before_version::text
 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3
 ORDER BY factor_id LIMIT $4::integer`
