package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMFAOTPInputPage bounds one native all-purpose issuance prefix.
// Use an empty AfterSessionID initially and the returned continuation only
// after committing the previous page. Both values are trusted worker input,
// not public request parameters or authorization. Limit must be between 1–64.
type UserAnonymizeMFAOTPInputPage struct {
	AfterSessionID string
	Limit          uint16
}

// Format keeps pseudonymous continuation identifiers out of diagnostics.
func (UserAnonymizeMFAOTPInputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeMFAOTPInputPage(redacted)"))
}

// UserAnonymizeMFAOTPInputPageResult is provisional until caller commit.
// Examined counts all-purpose receipts, while Staged counts exact native OTP
// inputs replaced or already disposed in the same generation. More and
// NextSessionID describe only this issuance prefix, never MFA completion,
// consumer acknowledgement or proof that all subject artifacts were erased.
// Held returns no progress and does not disclose whether receipts exist.
type UserAnonymizeMFAOTPInputPageResult struct {
	Held, More       bool
	Examined, Staged uint16
	NextSessionID    string
}

// Format keeps pseudonymous continuation identifiers out of diagnostics.
func (UserAnonymizeMFAOTPInputPageResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeMFAOTPInputPageResult(redacted)"))
}

// CheckUserAnonymizeMFAOTPInputStorage checks the exact physical full native
// issuance subject/session index using the borrowed primary pool. It derives a
// bounded context, starts no transaction or background work, reads no receipt
// identifiers, installs nothing and does not establish lifecycle admission or
// permission to erase. The caller retains pool ownership; calls are safe
// concurrently. Missing, invalid or incompatible storage fails closed.
func (r *Repository) CheckUserAnonymizeMFAOTPInputStorage(ctx context.Context) error {
	if r == nil || ctx == nil || r.pool == nil || r.pool.Raw() == nil || r.maximumDuration <= 0 || r.maximumDuration > time.Minute {
		return identity.InvalidInputError{Field: "session_anonymization_mfa_otp_input_storage"}
	}
	schema := strings.Trim(r.schema, `"`)
	if !validSchema(schema) || (pgx.Identifier{schema}).Sanitize() != r.schema {
		return identity.InvalidInputError{Field: "session_anonymization_mfa_otp_input_storage"}
	}
	call, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	return requireSessionCacheTargetStorage(call, r.pool.Raw(), schema)
}

// EraseUserAnonymizeMFAOTPInputPage stages original committed OTP-completion
// input erasure through retained native session issuance receipts. It borrows
// tx, starts no transaction or goroutine, and never commits or rolls it back.
// The caller must supply a bounded primary transaction, retain its locks until
// commit, roll back on every error and retry the same page after uncertain
// commit. Independent calls require separate serial transaction handles.
//
// Install IssueMigrationSource, the full subject/session index from
// UserAnonymizeCacheTargetMigrationSource, and the validated kernel
// UserAnonymizeMFAOTPInputMigrationSource first. Complete retained native
// issuance lineage is an explicit prerequisite: external imports and missing
// historical receipts are not discovered here. No schema or journal is added.
//
// Each call locks the actual frozen identity/mfa admission and live hold before
// inspecting session storage. At most Limit+1 all-purpose receipts are read
// before OTP filtering. Only identity.mfa.otp-verify receipts in the first
// Limit are submitted to the exact kernel eraser; an absent or incompatible
// original fails the entire page without returning a continuation. Non-OTP
// receipts, original command outputs and native issuance evidence stay intact.
func (r *Repository) EraseUserAnonymizeMFAOTPInputPage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeMFAOTPInputSelection, page UserAnonymizeMFAOTPInputPage) (UserAnonymizeMFAOTPInputPageResult, error) {
	var zero UserAnonymizeMFAOTPInputPageResult
	invalid := identity.InvalidInputError{Field: "session_anonymization_mfa_otp_input_page"}
	if r == nil || ctx == nil || nilIssueDependency(tx) || r.maximumDuration <= 0 || r.maximumDuration > time.Minute ||
		!validSessionCompletionScope(ctx, scope) || page.Limit < 1 || page.Limit > 64 ||
		(page.AfterSessionID != "" && !scopeID(page.AfterSessionID)) || selection.Contract.Version == 0 ||
		selection.Contract.Fingerprint == ([32]byte{}) || selection.RetentionPolicyVersion == 0 {
		return zero, invalid
	}
	schema := strings.Trim(r.schema, `"`)
	if !validSchema(schema) || (pgx.Identifier{schema}).Sanitize() != r.schema {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/mfa", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeMFAOTPInputPageResult{Held: true}, nil
	}
	receipts, err := readMFAOTPInputReceiptPage(call, tx, schema, scope, page)
	if err != nil {
		return zero, err
	}
	result := UserAnonymizeMFAOTPInputPageResult{}
	if len(receipts) > int(page.Limit) {
		result.More = true
		receipts = receipts[:page.Limit]
		result.NextSessionID = receipts[len(receipts)-1].session
	}
	for _, receipt := range receipts {
		result.Examined++
		if receipt.purpose != "identity.mfa.otp-verify" {
			continue
		}
		original := identity.CommandID(base64.RawURLEncoding.EncodeToString(receipt.command))
		staged, err := kernel.StageUserAnonymizeMFAOTPInputErasure(call, tx, scope, original, selection)
		if err != nil {
			return zero, err
		}
		// A selected native receipt asserts that this exact original exists.
		// Absent is not an empty page, and the retained user lock prevents a
		// hold change between admission and the same-transaction kernel stage.
		if staged.Status != kernel.UserAnonymizeMFAOTPInputStaged {
			return zero, identity.ConflictError{}
		}
		result.Staged++
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	return result, nil
}

type mfaOTPInputReceipt struct {
	session, purpose string
	command          []byte
}

func readMFAOTPInputReceiptPage(ctx context.Context, reader sessionCacheTargetStorageReader, schema string, scope kernel.UserAnonymizeCascadeScope, page UserAnonymizeMFAOTPInputPage) ([]mfaOTPInputReceipt, error) {
	if err := requireSessionCacheTargetStorage(ctx, reader, schema); err != nil {
		return nil, err
	}
	rows, err := reader.Query(ctx, mfaOTPInputReceiptPageSQL(schema), string(scope.TenantID), string(scope.UserID), page.AfterSessionID, int32(page.Limit+1))
	if err != nil {
		return nil, sessionCacheTargetReadError(ctx, err)
	}
	defer rows.Close()
	var receipts []mfaOTPInputReceipt
	previous := page.AfterSessionID
	for rows.Next() {
		if len(receipts) >= int(page.Limit)+1 {
			return nil, identity.UnavailableError{}
		}
		var receipt mfaOTPInputReceipt
		if err := rows.Scan(&receipt.session, &receipt.purpose, &receipt.command); err != nil || ctx.Err() != nil {
			return nil, sessionCacheTargetReadError(ctx, err)
		}
		if !scopeID(receipt.session) || receipt.session <= previous || receipt.purpose == "" || len(receipt.purpose) > 128 || len(receipt.command) != 16 {
			return nil, identity.UnavailableError{}
		}
		if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(receipt.command)); err != nil {
			return nil, identity.UnavailableError{}
		}
		receipt.session, receipt.purpose = strings.Clone(receipt.session), strings.Clone(receipt.purpose)
		receipt.command = append([]byte(nil), receipt.command...)
		receipts = append(receipts, receipt)
		previous = receipt.session
	}
	if err := rows.Err(); err != nil || ctx.Err() != nil {
		return nil, sessionCacheTargetReadError(ctx, err)
	}
	return receipts, nil
}

func mfaOTPInputReceiptPageSQL(schema string) string {
	// The native unique (tenant,session) key gives stable cursor identity. Keep
	// the full subject index's order and bound before testing OTP purpose, so
	// sparse OTP history cannot cause an unbounded walk through other receipts.
	return `SELECT session_id,purpose,command_id FROM ` + pgx.Identifier{schema, "session_issuances"}.Sanitize() + `
 WHERE tenant_id=$1 AND user_id BETWEEN $2 AND $2 AND session_id>$3
 ORDER BY user_id,session_id LIMIT $4::integer`
}
