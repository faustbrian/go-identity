package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordResetCompletionOriginPage selects 1..32 original commands after
// an optional canonical CommandID. Ordering is decoded binary, not encoded text.
// A cursor identifies a row, not authority or durable cleanup progress.
type UserAnonymizePasswordResetCompletionOriginPage struct {
	After identity.CommandID
	Limit int
}

// UserAnonymizePasswordResetCompletionOrigins contains immutable replacement custody
// candidates only. Unkeyed and previously cleaned originals remain candidates;
// no result establishes that preparation/output exists or needs erasure.
// NextCursor is the last returned original, never the unconsumed lookahead;
// an empty or held page carries no cursor. HasMore is only a same-page hint.
type UserAnonymizePasswordResetCompletionOrigins struct {
	Commands   []identity.CommandID
	NextCursor identity.CommandID
	HasMore    bool
	Held       bool
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePasswordResetCompletionOrigins) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizePasswordResetCompletionOrigins(redacted)")
}

// ListUserAnonymizePasswordResetCompletionOrigins discovers only EMAIL password
// reset-completion custody, never changes, phone resets or reset requests. It
// borrows the caller's finite primary transaction. Each page locks and checks
// the current pending cascade, user,
// hold and frozen password consumer contract before inspecting replacement
// custody. A hold returns no inspection or progress, even before index rollout.
// Install UserAnonymizePasswordResetCompletionOriginsMigrationSource before enabling
// unheld discovery; missing, invalid or differently defined indexes fail closed.
//
// This method reads no original command journal/output and writes no marker,
// acknowledgement or authorization. The kernel admission owner independently
// validates the requesting cascade's original command. The separately installed
// bounded reset-completion writer must decide whether a discovered original has erasable
// output. Retain admission locks until commit/rollback; every error returns zero
// and requires rollback. No transaction or resource ownership is transferred.
func (r *Repository) ListUserAnonymizePasswordResetCompletionOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetCompletionOriginPage) (UserAnonymizePasswordResetCompletionOrigins, error) {
	return r.listUserAnonymizePasswordResetCompletionOrigins(ctx, tx, scope, selection, page, userAnonymizePasswordResetCompletionOriginsSQL, userAnonymizePasswordResetCompletionOriginsIndexReadySQL)
}

func (r *Repository) listUserAnonymizePasswordResetCompletionOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetCompletionOriginPage, originsSQL, readinessSQL string) (UserAnonymizePasswordResetCompletionOrigins, error) {
	var zero UserAnonymizePasswordResetCompletionOrigins
	cursor, err := passwordResetCompletionOriginCursor(page)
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
		return UserAnonymizePasswordResetCompletionOrigins{Held: true}, nil
	}
	var ready bool
	if err := tx.QueryRow(bounded, readinessSQL).Scan(&ready); err != nil || !ready {
		return zero, readerFailure(bounded)
	}
	rows, err := tx.Query(bounded, originsSQL, string(scope.TenantID), string(scope.UserID), cursor, int32(page.Limit+1))
	if err != nil {
		return zero, readerFailure(bounded)
	}
	defer rows.Close()
	result := UserAnonymizePasswordResetCompletionOrigins{}
	previous := cursor
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil || len(raw) != 16 || bytes.Compare(raw, previous) <= 0 {
			return zero, readerFailure(bounded)
		}
		id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
		if err != nil {
			return zero, password.ErrPasswordWork
		}
		if len(result.Commands) == page.Limit {
			if result.HasMore {
				return zero, password.ErrPasswordWork
			}
			result.HasMore = true
			previous = bytes.Clone(raw)
			continue
		}
		result.Commands = append(result.Commands, id)
		result.NextCursor = id
		previous = bytes.Clone(raw)
	}
	if rows.Err() != nil {
		return zero, readerFailure(bounded)
	}
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	return result, nil
}

func passwordResetCompletionOriginCursor(page UserAnonymizePasswordResetCompletionOriginPage) ([]byte, error) {
	if page.Limit < 1 || page.Limit > 32 {
		return nil, password.ErrPasswordWork
	}
	if page.After == "" {
		// Empty bytea sorts before every native 16-byte command, without an OR
		// predicate that can prevent a generic plan from seeking by command ID.
		return []byte{}, nil
	}
	if _, err := identity.ParseCommandID(string(page.After)); err != nil {
		return nil, password.ErrPasswordWork
	}
	return base64.RawURLEncoding.DecodeString(string(page.After))
}

// EMAIL reset completion shares this table with changes (native migration 6).
// The literal purpose must match the partial index to bound examined work too.
const userAnonymizePasswordResetCompletionOriginsSQL = `SELECT command_id
 FROM identity_password.replacements
 WHERE tenant_id=$1 AND user_id=$2 AND purpose='identity.password.reset-complete' AND command_id>$3::bytea
 ORDER BY command_id LIMIT $4`

const userAnonymizePasswordResetCompletionOriginsIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.replacements_user_anonymize_reset_completion_origins')
 AND i.indrelid='identity_password.replacements'::pg_catalog.regclass
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='user_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='(purpose = ''identity.password.reset-complete''::text)'
)`
