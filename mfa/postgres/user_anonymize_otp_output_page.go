package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOTPOutputPage selects a finite page of the subject's retained
// OTP send and verify outputs. Start with an empty AfterCommandID, then retain
// NextCommandID after caller commit. Limit must be 1..64.
type UserAnonymizeOTPOutputPage struct {
	AfterCommandID identity.CommandID
	Limit          uint16
}

// UserAnonymizeOTPOutputPageResult describes provisional local effects.
// Held means no output was read or erased. More=false ends this traversal.
type UserAnonymizeOTPOutputPageResult struct {
	Held, More    bool
	Erased        uint16
	NextCommandID identity.CommandID
}

// Format keeps command identity out of diagnostics.
func (UserAnonymizeOTPOutputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.UserAnonymizeOTPOutputPageResult(redacted)"))
}

// EraseUserAnonymizeOTPOutputPage erases the generated output of the
// subject's committed OTP send and verify commands under the exact consumer
// admission. Each command goes to the kernel eraser that owns its shape: the
// active step-up eraser first, then, when it reports absence or another
// shape, the enrollment send or confirmation eraser. A command neither owns
// is a conflict, never false absence. Install
// the kernel OTP active, enrollment send and confirmation output migrations.
func EraseUserAnonymizeOTPOutputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, page UserAnonymizeOTPOutputPage) (UserAnonymizeOTPOutputPageResult, error) {
	var zero UserAnonymizeOTPOutputPageResult
	if ctx == nil || tx == nil || selection.ID != "identity/mfa" || page.Limit == 0 || page.Limit > 64 {
		return zero, identity.InvalidInputError{Field: "user_anonymize_otp_output_page"}
	}
	after := []byte{}
	if page.AfterCommandID != "" {
		if _, err := identity.ParseCommandID(string(page.AfterCommandID)); err != nil {
			return zero, identity.InvalidInputError{Field: "user_anonymize_otp_output_page"}
		}
		after, _ = base64.RawURLEncoding.DecodeString(string(page.AfterCommandID))
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeOTPOutputPageResult{Held: true}, nil
	}
	rows, err := tx.Query(ctx, userAnonymizeOTPOutputPageSQL, string(scope.TenantID), string(scope.UserID), after, int32(page.Limit)+1)
	if err != nil {
		return zero, err
	}
	type candidate struct {
		purpose string
		command identity.CommandID
	}
	var selected []candidate
	for rows.Next() {
		var purpose string
		var key []byte
		if err := rows.Scan(&purpose, &key); err != nil {
			rows.Close()
			return zero, err
		}
		selected = append(selected, candidate{purpose: purpose, command: identity.CommandID(base64.RawURLEncoding.EncodeToString(key))})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return zero, err
	}
	result := UserAnonymizeOTPOutputPageResult{More: len(selected) > int(page.Limit)}
	if result.More {
		selected = selected[:page.Limit]
	}
	for _, c := range selected {
		if err := eraseUserAnonymizeOTPOutput(ctx, tx, scope, selection, c.purpose, c.command); err != nil {
			return zero, err
		}
		result.Erased++
		result.NextCommandID = c.command
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func eraseUserAnonymizeOTPOutput(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, purpose string, command identity.CommandID) error {
	active, err := withUserAnonymizeSavepoint(ctx, tx, func(tx pgx.Tx) (bool, error) {
		r, err := kernel.StageUserAnonymizeOTPActiveOutputErasure(ctx, tx, scope, command, kernel.UserAnonymizeOTPActiveOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil {
			return false, err
		}
		return r.Status == kernel.UserAnonymizeOTPActiveOutputStaged, nil
	})
	// The active eraser refuses another owner's shape as a conflict; only
	// then does the enrollment eraser decide.
	if active {
		return nil
	}
	if err != nil && !errors.As(err, new(identity.ConflictError)) {
		return err
	}
	_, err = withUserAnonymizeSavepoint(ctx, tx, func(tx pgx.Tx) (bool, error) {
		if purpose == "identity.mfa.otp-send" {
			r, err := kernel.StageUserAnonymizeOTPEnrollmentSendOutputErasure(ctx, tx, scope, command, kernel.UserAnonymizeOTPEnrollmentSendOutputSelection{
				Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
			})
			if err == nil && r.Status != kernel.UserAnonymizeOTPEnrollmentSendOutputStaged {
				err = identity.ConflictError{}
			}
			return true, err
		}
		r, err := kernel.StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx, tx, scope, command, kernel.UserAnonymizeOTPEnrollmentConfirmationOutputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err == nil && r.Status != kernel.UserAnonymizeOTPEnrollmentConfirmationOutputStaged {
			err = identity.ConflictError{}
		}
		return true, err
	})
	return err
}

// withUserAnonymizeSavepoint runs one kernel stage in a savepoint, so a
// refused stage leaves the caller's transaction usable for the next owner.
func withUserAnonymizeSavepoint(ctx context.Context, tx pgx.Tx, stage func(pgx.Tx) (bool, error)) (bool, error) {
	nested, err := tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	done, err := stage(nested)
	if err != nil {
		if rollback := nested.Rollback(ctx); rollback != nil {
			return false, errors.Join(err, rollback)
		}
		return false, err
	}
	return done, nested.Commit(ctx)
}

// Candidates are the subject's committed OTP send and verify commands that
// still hold generated output: sends and verifies keyed on the subject's own
// mapping, and verifies recorded in the subject's OTP proofs. Both sources
// are read through their subject-leading keys.
const userAnonymizeOTPOutputOriginsSQL = `SELECT m.route_id AS purpose,m.command_id FROM identity.request_key_mappings m
 JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.tenant_id=$1 AND m.actor_id=$2 AND m.actor_kind='user' AND m.method='POST'
 AND m.route_id IN ('identity.mfa.otp-send','identity.mfa.otp-verify')
 UNION SELECT v.purpose,v.command_id FROM identity_mfa.otp_factor_verifications v
 WHERE v.tenant_id=$1 AND v.user_id=$2 AND v.purpose='identity.mfa.otp-verify'`

const userAnonymizeOTPOutputPageSQL = `SELECT c.purpose,c.command_id FROM (` + userAnonymizeOTPOutputOriginsSQL + `) o
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=($1,o.purpose,o.command_id)
 WHERE c.state='committed' AND c.preparation_ciphertext IS NOT NULL AND c.command_id>$3
 ORDER BY c.command_id LIMIT $4::integer`
