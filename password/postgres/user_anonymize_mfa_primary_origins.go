package passwordpostgres

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMFAPrimaryOriginPage selects 1..32 original commands after an
// optional canonical CommandID. Ordering is decoded binary, not encoded text.
// A cursor identifies a row, not authority or durable cleanup progress.
type UserAnonymizeMFAPrimaryOriginPage struct {
	After identity.CommandID
	Limit int
}

// UserAnonymizeMFAPrimaryOrigins contains retained original non-final password
// primary candidates across installed email, username and phone/password MFA
// profiles. No result proves erasure, acknowledgement or completion. NextCursor
// is the last returned original, never the unconsumed lookahead; empty and held
// pages carry no cursor. HasMore is only a same-page hint.
type UserAnonymizeMFAPrimaryOrigins struct {
	Commands   []identity.CommandID
	NextCursor identity.CommandID
	HasMore    bool
	Held       bool
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizeMFAPrimaryOrigins) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizeMFAPrimaryOrigins(redacted)")
}

// ListUserAnonymizeMFAPrimaryOrigins borrows the caller's finite primary
// transaction. Each page locks and checks the current pending cascade, user,
// hold and frozen password consumer contract before inspecting retained native
// MFA primary records. A hold returns no inspection or progress, even before
// index rollout. Install UserAnonymizeMFAPrimaryOriginsMigrationSource before
// enabling unheld discovery; missing, invalid or differently defined indexes
// fail closed.
//
// This method reads no proof bytes or discovered original journal/output and
// writes no marker, acknowledgement or authorization. The kernel admission owner
// independently validates the requesting cascade's original command. The bounded
// erasure writer must separately validate each discovered original. Retain the
// admission locks until commit/rollback; every error returns zero and requires
// rollback. No transaction or resource ownership is transferred, and an empty
// page proves no completion.
func (r *Repository) ListUserAnonymizeMFAPrimaryOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizeMFAPrimaryOriginPage) (UserAnonymizeMFAPrimaryOrigins, error) {
	var zero UserAnonymizeMFAPrimaryOrigins
	cursor, err := signinRecordOriginCursor(UserAnonymizeSigninRecordOriginPage(page))
	if ctx == nil || !r.configuredWriter() || err != nil {
		return zero, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, password.ErrPasswordWork
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeMFAPrimaryOrigins{Held: true}, nil
	}
	var ready bool
	if err := tx.QueryRow(bounded, userAnonymizeMFAPrimaryOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		return zero, readerFailure(bounded)
	}
	rows, err := tx.Query(bounded, userAnonymizeMFAPrimaryOriginsSQL, string(scope.TenantID), string(scope.UserID), cursor, int32(page.Limit+1))
	if err != nil {
		return zero, readerFailure(bounded)
	}
	defer rows.Close()
	result, err := collectSigninRecordOrigins(bounded, rows, cursor, page.Limit)
	if err != nil {
		return zero, err
	}
	return UserAnonymizeMFAPrimaryOrigins(result), nil
}

// persistMFASigninPrimary inserts each native record in its original command's
// transaction and requires proof_id to equal that canonical command ID across
// all supported purposes. Command-only pagination therefore needs no secondary
// purpose key or post-LIMIT command-state filter. The retained-row predicate
// matches the partial index and excludes already disposed payloads.
const userAnonymizeMFAPrimaryOriginsSQL = `SELECT command_id
 FROM identity_password.mfa_primary_records
 WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL AND command_id>$3::bytea
 ORDER BY command_id LIMIT $4`

const userAnonymizeMFAPrimaryOriginsIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.mfa_primary_records_user_anonymize_origins')
 AND i.indrelid='identity_password.mfa_primary_records'::pg_catalog.regclass
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='user_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='(record IS NOT NULL)'
)`
