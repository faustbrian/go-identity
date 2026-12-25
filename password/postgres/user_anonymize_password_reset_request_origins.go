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

// UserAnonymizePasswordResetRequestOriginPage selects 1..32 original commands
// after an optional canonical CommandID. Ordering is the retained Capability
// index's PostgreSQL text collation, not decoded binary or chronological order.
// A cursor identifies a row, not authority or durable cleanup progress.
type UserAnonymizePasswordResetRequestOriginPage struct {
	After identity.CommandID
	Limit int
}

// UserAnonymizePasswordResetRequestOrigins contains retained email-reset grant
// origin candidates only, including consumed/expired grants and previously
// cleaned originals. No result establishes that preparation/output exists or
// needs erasure. NextCursor is the last returned original, never the unconsumed
// lookahead; empty and held pages carry no cursor. HasMore is a same-page hint.
type UserAnonymizePasswordResetRequestOrigins struct {
	Commands   []identity.CommandID
	NextCursor identity.CommandID
	HasMore    bool
	Held       bool
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePasswordResetRequestOrigins) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizePasswordResetRequestOrigins(redacted)")
}

// ListUserAnonymizePasswordResetRequestOrigins discovers email password-reset
// request candidates from native reset-complete grants bound to the admitted
// original account subject, never an actor or anonymous delivery label. It
// borrows the caller's finite primary transaction. Each page locks and checks
// the current pending cascade, user, hold and frozen password consumer contract
// before inspecting the origin index or rows. A hold returns no inspection or
// progress, even before index rollout. Install Capability's optional password-
// reset delivery origin index first; missing or differently defined indexes
// fail closed.
//
// This method reads no discovered original journal/output and writes no marker,
// acknowledgement or authorization. The kernel admission owner independently
// validates the requesting cascade's original command. The separately installed
// reset-request output writer must validate each discovered original's immutable
// plan and decide whether it has erasable output. Retain admission locks until
// commit/rollback; every error returns zero and requires rollback. No transaction
// or resource ownership is transferred, and an empty page proves no completion.
func (r *Repository) ListUserAnonymizePasswordResetRequestOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetRequestOriginPage) (UserAnonymizePasswordResetRequestOrigins, error) {
	return r.listUserAnonymizePasswordResetRequestOrigins(ctx, tx, scope, selection, page, userAnonymizePasswordResetRequestOriginsSQL, userAnonymizePasswordResetRequestOriginsIndexReadySQL)
}

func (r *Repository) listUserAnonymizePasswordResetRequestOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetRequestOriginPage, originsSQL, readinessSQL string) (UserAnonymizePasswordResetRequestOrigins, error) {
	var zero UserAnonymizePasswordResetRequestOrigins
	cursor, err := passwordResetRequestOriginCursor(page)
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
		return UserAnonymizePasswordResetRequestOrigins{Held: true}, nil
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
	return collectPasswordResetRequestOrigins(bounded, rows, page)
}

func passwordResetRequestOriginCursor(page UserAnonymizePasswordResetRequestOriginPage) (string, error) {
	if page.Limit < 1 || page.Limit > 32 {
		return "", password.ErrPasswordWork
	}
	if page.After != "" {
		if _, err := identity.ParseCommandID(string(page.After)); err != nil {
			return "", password.ErrPasswordWork
		}
	}
	// Like native reset-delivery discovery, the empty text cursor starts before
	// canonical IDs without an OR predicate that defeats a generic index seek.
	return string(page.After), nil
}

func collectPasswordResetRequestOrigins(ctx context.Context, rows pgx.Rows, page UserAnonymizePasswordResetRequestOriginPage) (UserAnonymizePasswordResetRequestOrigins, error) {
	var zero UserAnonymizePasswordResetRequestOrigins
	result := zero
	seen := map[identity.CommandID]struct{}{page.After: {}}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return zero, readerFailure(ctx)
		}
		id, err := identity.ParseCommandID(raw)
		if err != nil {
			return zero, password.ErrPasswordWork
		}
		if _, duplicate := seen[id]; duplicate {
			return zero, password.ErrPasswordWork
		}
		seen[id] = struct{}{}
		// Ordering belongs to PostgreSQL's native text collation. Comparing
		// decoded commands here would reject valid pages from the existing index.
		if len(result.Commands) == page.Limit {
			if result.HasMore {
				return zero, password.ErrPasswordWork
			}
			result.HasMore = true
			continue
		}
		result.Commands = append(result.Commands, id)
		result.NextCursor = id
	}
	if rows.Err() != nil {
		return zero, readerFailure(ctx)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

// Capability's 001_password_reset_delivery_origins.sql intentionally retains
// consumed/expired grants: original account custody outlives grant usability.
// Match that index's literal purpose, null predicates and native text ordering.
const userAnonymizePasswordResetRequestOriginsSQL = `SELECT origin_command_id
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.password.reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL
 AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

const userAnonymizePasswordResetRequestOriginsIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_password_reset_delivery_origins')
 AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='subject_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='origin_command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='((purpose = ''identity.password.reset-complete''::text) AND (subject_id IS NOT NULL) AND (origin_command_id IS NOT NULL))'
)`
