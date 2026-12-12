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

// UserAnonymizeReauthenticationRecordOriginPage selects 1..32 original native
// password-verification commands after an optional canonical CommandID. Ordering
// is decoded binary, not encoded text. A cursor is not cleanup authority.
type UserAnonymizeReauthenticationRecordOriginPage struct {
	After identity.CommandID
	Limit int
}

// UserAnonymizeReauthenticationRecordOrigins contains retained original native
// password-verification candidates belonging to the pending proof subject, not
// a consumed command's target. NextCursor is the last returned original, never
// the lookahead; empty and held pages carry no cursor. HasMore is a same-page
// hint, not durable progress. No page proves erasure or completion.
type UserAnonymizeReauthenticationRecordOrigins struct {
	Commands   []identity.CommandID
	NextCursor identity.CommandID
	HasMore    bool
	Held       bool
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizeReauthenticationRecordOrigins) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizeReauthenticationRecordOrigins(redacted)")
}

// ListUserAnonymizeReauthenticationRecordOrigins borrows the caller's finite
// primary transaction. Each page locks and checks the current pending cascade,
// proof subject, lawful hold and frozen password consumer selection. A hold
// returns without inspecting records or index readiness. Install the complete
// UserAnonymizeReauthenticationRecordMigrationSource followed by
// UserAnonymizeReauthenticationRecordOriginsMigrationSource before enabling
// unheld discovery; missing, invalid or differently defined indexes fail closed.
//
// This method reads no signed/proof bytes, original journal or consuming command
// and writes no marker, acknowledgement or authorization. The native Verify
// writer commits each record with its original command; the separate exact
// StageUserAnonymizeReauthenticationRecordErasure must independently verify
// that original journal before erasure. Retain the admission locks through
// commit/rollback. Every error returns zero and requires rollback; transaction
// and resource ownership remain with the caller. An empty page is not an
// acknowledgement or evidence of consumer completion.
func (r *Repository) ListUserAnonymizeReauthenticationRecordOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizeReauthenticationRecordOriginPage) (UserAnonymizeReauthenticationRecordOrigins, error) {
	var zero UserAnonymizeReauthenticationRecordOrigins
	cursor, err := reauthenticationRecordOriginCursor(page)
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
		return UserAnonymizeReauthenticationRecordOrigins{Held: true}, nil
	}
	var ready bool
	if err := tx.QueryRow(bounded, userAnonymizeReauthenticationRecordOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		return zero, readerFailure(bounded)
	}
	rows, err := tx.Query(bounded, userAnonymizeReauthenticationRecordOriginsSQL, string(scope.TenantID), string(scope.UserID), cursor, int32(page.Limit+1))
	if err != nil {
		return zero, readerFailure(bounded)
	}
	defer rows.Close()
	return collectReauthenticationRecordOrigins(bounded, rows, cursor, page.Limit)
}

func reauthenticationRecordOriginCursor(page UserAnonymizeReauthenticationRecordOriginPage) ([]byte, error) {
	return signinRecordOriginCursor(UserAnonymizeSigninRecordOriginPage(page))
}

func collectReauthenticationRecordOrigins(ctx context.Context, rows pgx.Rows, cursor []byte, limit int) (UserAnonymizeReauthenticationRecordOrigins, error) {
	result, err := collectSigninRecordOrigins(ctx, rows, cursor, limit)
	return UserAnonymizeReauthenticationRecordOrigins(result), err
}

// reauthenticationPhase.ApplyFeature commits each native original atomically.
// The fixed purpose belongs in both query and partial index, so other purpose
// profiles cannot add post-seek filter work or widen the proof-subject scope.
const userAnonymizeReauthenticationRecordOriginsSQL = `SELECT command_id
 FROM identity_password.reauthentication_records
 WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL
 AND purpose='identity.password.verify' AND command_id>$3::bytea
 ORDER BY command_id LIMIT $4`

const userAnonymizeReauthenticationRecordOriginsIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.reauthentication_records_user_anonymize_origins')
 AND i.indrelid='identity_password.reauthentication_records'::pg_catalog.regclass
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='user_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='((record IS NOT NULL) AND (purpose = ''identity.password.verify''::text))'
)`
