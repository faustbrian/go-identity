package mfapostgres

import (
	"context"
	"encoding/base64"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPStepUpOutputPage selects 1..64 retained native TOTP proof
// origins, including originals whose signed proof material was disposed. Start
// with an empty AfterProofID; retain the returned cursor only after commit.
type UserAnonymizeTOTPStepUpOutputPage struct {
	AfterProofID string
	Limit        uint16
}

// Format keeps retained proof identity out of diagnostics.
func (UserAnonymizeTOTPStepUpOutputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPStepUpOutputPage(redacted)"))
}

// UserAnonymizeTOTPStepUpOutputPageResult describes provisional local work.
// Staged includes exact already-disposed retries. Held discloses no progress.
// More=false ends only this traversal, not MFA cleanup or acknowledgement.
// Counts and cursors do not prove earlier pages committed. Every nonempty
// successful page returns its last proof cursor; an empty page has no cursor.
type UserAnonymizeTOTPStepUpOutputPageResult struct {
	Held, More       bool
	Examined, Staged uint16
	NextProofID      string
}

// Format keeps retained proof identity and page state out of diagnostics.
func (UserAnonymizeTOTPStepUpOutputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeTOTPStepUpOutputPageResult(redacted)"))
}

// EraseUserAnonymizeTOTPStepUpOutputPage locks committed anonymization
// admission and the frozen identity/mfa selector before reading native TOTP
// proof origins. It passes each exact original command to the public kernel
// output owner in the same borrowed primary transaction. Only exact Staged
// results count; absent, held or incompatible originals fail with no progress.
//
// Install FactorVerificationMigrationSource's subject index and both kernel
// UserAnonymizeTOTPStepUpOutputMigrationSource phases, and upgrade terminal
// replay readers before activation. A hold returns before optional schema
// inspection. The native subject/proof index bounds the read to Limit+1 before
// dispatch. Signed proof records and encrypted preparation output are never
// selected here; ordinary proof erasure and retained topology are unchanged.
//
// Supply a finite context and roll back every error, including after an earlier
// original staged successfully. The caller owns commit, retry, retention,
// dispatch and readiness. No output, original command, MFA acknowledgement or
// account terminalization is exposed.
func EraseUserAnonymizeTOTPStepUpOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeTOTPStepUpOutputPage) (UserAnonymizeTOTPStepUpOutputPageResult, error) {
	var zero UserAnonymizeTOTPStepUpOutputPageResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_stepup_output_page"}
	if ctx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if page.AfterProofID != "" {
		if _, err := identity.ParseCommandID(page.AfterProofID); err != nil {
			return zero, invalid
		}
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeTOTPStepUpOutputPageResult{Held: true}, nil
	}
	origins, err := readUserAnonymizeTOTPStepUpOutputOrigins(ctx, tx, scope, page.AfterProofID, page.Limit)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeTOTPStepUpOutputPageResult{More: len(origins) > int(page.Limit)}
	if result.More {
		origins = origins[:page.Limit]
	}
	for _, origin := range origins {
		staged, err := kernel.StageUserAnonymizeTOTPStepUpOutputErasure(ctx, tx, scope, origin.original, kernel.UserAnonymizeTOTPStepUpOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return zero, err
		}
		if staged.Status != kernel.UserAnonymizeTOTPStepUpOutputStaged {
			return zero, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	result.Examined = uint16(len(origins))
	if len(origins) != 0 {
		result.NextProofID = origins[len(origins)-1].proof
	}
	return result, nil
}

type userAnonymizeTOTPStepUpOutputOrigin struct {
	proof    string
	original identity.CommandID
}

func readUserAnonymizeTOTPStepUpOutputOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, after string, limit uint16) ([]userAnonymizeTOTPStepUpOutputOrigin, error) {
	rows, err := tx.Query(ctx, userAnonymizeTOTPStepUpOutputPageSQL, string(scope.TenantID), string(scope.UserID), after, int32(limit)+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	origins := make([]userAnonymizeTOTPStepUpOutputOrigin, 0, int(limit)+1)
	previous := after
	for rows.Next() {
		var origin userAnonymizeTOTPStepUpOutputOrigin
		var command []byte
		var purpose string
		if err := rows.Scan(&origin.proof, &command, &purpose); err != nil {
			return nil, err
		}
		_, proofErr := identity.ParseCommandID(origin.proof)
		if proofErr != nil || len(command) != 16 || origin.proof != base64.RawURLEncoding.EncodeToString(command) ||
			origin.proof <= previous || len(origins) == int(limit)+1 || purpose != "identity.mfa.totp-verify" {
			return nil, identity.UnavailableError{}
		}
		origin.original = identity.CommandID(origin.proof)
		origins = append(origins, origin)
		previous = origin.proof
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return origins, nil
}

// Full-key lower and subject-prefix upper bounds preserve the complete native
// index order under tenant skew. Do not filter by proof material or copied
// output presence: retained originals, including disposed proofs, own lineage.
const userAnonymizeTOTPStepUpOutputPageSQL = `SELECT v.proof_id,v.command_id,v.purpose
 FROM identity_mfa.factor_verifications v
 WHERE v.tenant_id=$1 AND v.user_id=$2
 AND (v.tenant_id,v.user_id,v.proof_id)>($1::text COLLATE "C",$2::text COLLATE "C",$3::text COLLATE "C")
 AND (v.tenant_id,v.user_id)<=($1::text COLLATE "C",$2::text COLLATE "C")
 ORDER BY v.tenant_id,v.user_id,v.proof_id LIMIT $4::integer`
