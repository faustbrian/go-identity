package postgres

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ReadUserAnonymizeMFAOTPLoginOriginals reads committed OTP-login original
// candidates from retained native issuance history for the exact tenant and
// subject. maximum (1–1024) bounds all-purpose receipts before OTP filtering;
// more reports that this bound omitted history, never that cleanup completed.
// IDs are independently owned pseudonymous data and must not be logged.
//
// The caller supplies trusted scope and a bounded primary transaction, locks
// current consumer admission/hold before calling, and retains those locks
// through its own verification and commit. Calls borrow tx serially, never
// mutate data, start a transaction or goroutine, commit, or roll back. Any read
// failure returns no candidates or progress. Concurrent calls need independent
// transaction handles; the repository owns no additional resources.
//
// Install IssueMigrationSource and UserAnonymizeCacheTargetMigrationSource
// first. Complete retained native issuance history is a prerequisite: imports,
// deleted receipts, and pre-session pending/aborted origins are not covered.
// Receipts select candidates only; the kernel must authenticate each original,
// disposition and continuation lineage before deciding consumer completion.
func (r *Repository) ReadUserAnonymizeMFAOTPLoginOriginals(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, maximum uint16) ([]identity.CommandID, bool, error) {
	invalid := identity.InvalidInputError{Field: "session_anonymization_mfa_otp_origins"}
	if r == nil || ctx == nil || nilIssueDependency(tx) || r.maximumDuration <= 0 || r.maximumDuration > time.Minute ||
		!validSessionCompletionScope(ctx, scope) || maximum < 1 || maximum > 1024 {
		return nil, false, invalid
	}
	schema := strings.Trim(r.schema, `"`)
	if !validSchema(schema) || (pgx.Identifier{schema}).Sanitize() != r.schema {
		return nil, false, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, false, invalid
	}
	call, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return nil, false, sessionCacheTargetReadError(call, err)
	}

	var originals []identity.CommandID
	var after string
	remaining := maximum
	for {
		limit := min(remaining, uint16(64))
		receipts, err := readMFAOTPInputReceiptPage(call, tx, schema, scope, UserAnonymizeMFAOTPInputPage{AfterSessionID: after, Limit: limit})
		if err != nil {
			return nil, false, err
		}
		more := len(receipts) > int(limit)
		if more {
			receipts = receipts[:limit]
		}
		for _, receipt := range receipts {
			if receipt.purpose == "identity.mfa.otp-verify" {
				originals = append(originals, identity.CommandID(base64.RawURLEncoding.EncodeToString(receipt.command)))
			}
		}
		if err := call.Err(); err != nil {
			return nil, false, sessionCacheTargetReadError(call, err)
		}
		remaining -= uint16(len(receipts)) // #nosec G115 -- receipts is truncated to limit, which is at most remaining.
		if !more || remaining == 0 {
			return originals, more, nil
		}
		after = receipts[len(receipts)-1].session
	}
}
