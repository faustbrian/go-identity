package passwordpostgres

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetRequestInputOrigins contains authenticated original
// phone-reset request candidates, regardless of retained input or generated
// output. Only the separately selected kernel input writer decides whether an
// original's input is absent, retained or already erased.
//
// NextCursor is the last candidate inspected, never the unprocessed lookahead.
// Drained describes only this candidate window's snapshot, not completion of
// the password consumer or account. Held pages expose no inspection, cursor or
// drained claim; every error returns the zero result. Candidates are neither
// permission to erase nor proof that input exists.
type UserAnonymizePhoneResetRequestInputOrigins struct {
	Commands   []identity.CommandID
	NextCursor identity.CommandID
	Drained    bool
	Held       bool
}

// Format withholds original command identifiers from diagnostics.
func (UserAnonymizePhoneResetRequestInputOrigins) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizePhoneResetRequestInputOrigins(redacted)")
}

// ListUserAnonymizePhoneResetRequestInputOrigins discovers original request
// candidates through the native Capability phone-reset-complete grant index.
// It borrows a finite primary transaction and locks the live pending cascade,
// user, hold and frozen password consumer contract before inspecting storage.
// Holds return no progress even before index rollout; absent or differently
// defined indexes fail closed. Install Capability's existing optional phone
// reset origin index first. No additional origin index or output history is
// needed by this reader.
//
// The native C-collation range is materialized at Limit+1 before exact-key
// original command and claim metadata reads. Expired, consumed and revoked
// grants remain candidates. A candidate must retain its committed original
// plan and exact unretired claim, fingerprint and generation; disagreement
// fails the entire page. Input/output presence and disposition never filter
// candidates. The kernel input writer independently authenticates the original
// known-user plan and makes its own disposition under current admission.
//
// Retain admission locks until commit/rollback and roll back on every error.
// The reader exposes no ciphertext or plan, writes no acknowledgement, and
// transfers no transaction or resource ownership. Do not infer lifecycle
// completion from Drained.
func (r *Repository) ListUserAnonymizePhoneResetRequestInputOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestInputOrigins, error) {
	var zero UserAnonymizePhoneResetRequestInputOrigins
	cursor, err := phoneResetRequestOriginCursor(page)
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
		return UserAnonymizePhoneResetRequestInputOrigins{Held: true}, nil
	}
	var ready bool
	if err := tx.QueryRow(bounded, userAnonymizePhoneResetRequestOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		return zero, readerFailure(bounded)
	}
	rows, err := tx.Query(bounded, userAnonymizePhoneResetRequestInputOriginsSQL, string(scope.TenantID), string(scope.UserID), cursor, int32(page.Limit+1))
	if err != nil {
		return zero, readerFailure(bounded)
	}
	defer rows.Close()
	return collectPhoneResetRequestInputOrigins(bounded, rows, page)
}

func collectPhoneResetRequestInputOrigins(ctx context.Context, rows pgx.Rows, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestInputOrigins, error) {
	var zero UserAnonymizePhoneResetRequestInputOrigins
	result := UserAnonymizePhoneResetRequestInputOrigins{Drained: true}
	previous := string(page.After)
	inspected := 0
	for rows.Next() {
		var raw string
		var exact bool
		if err := rows.Scan(&raw, &exact); err != nil {
			return zero, readerFailure(ctx)
		}
		id, err := identity.ParseCommandID(raw)
		// Canonical IDs are ASCII, matching Capability's native C-collation
		// index order rather than the decoded command's binary order.
		if err != nil || raw <= previous || !exact {
			return zero, password.ErrPasswordWork
		}
		previous = raw
		inspected++
		if inspected > page.Limit {
			if inspected != page.Limit+1 {
				return zero, password.ErrPasswordWork
			}
			result.Drained = false
			continue
		}
		result.NextCursor = id
		result.Commands = append(result.Commands, id)
	}
	if rows.Err() != nil {
		return zero, readerFailure(ctx)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

// Bound the existing native grant range before authenticating original
// metadata. In particular, output erasure must not hide a retained input:
// neither its presence nor its disposition participates in this projection.
const userAnonymizePhoneResetRequestInputOriginsSQL = `WITH candidates AS MATERIALIZED (
 SELECT g.origin_command_id,g.origin_fingerprint,g.origin_generation
 FROM public.capability_identity_one_use g
 WHERE g.tenant_id=$1 AND g.subject_id=$2
 AND g.purpose='identity.phone.password-reset-complete'
 AND g.subject_id IS NOT NULL AND g.origin_command_id IS NOT NULL AND g.origin_command_id>$3
 ORDER BY g.origin_command_id LIMIT $4
)
SELECT g.origin_command_id,
 COALESCE(c.state='committed' AND c.terminal_class='committed' AND c.plan_present
 AND k.fingerprint IS NOT NULL AND NOT k.retired AND k.fingerprint=g.origin_fingerprint
 AND c.generation=g.origin_generation,false)
 FROM candidates g
 LEFT JOIN LATERAL (
  SELECT j.state,j.terminal_class,j.command_plan IS NOT NULL AS plan_present,j.generation
  FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-request'
  AND j.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64') LIMIT 1
 ) c ON true
 LEFT JOIN LATERAL (
  SELECT k.fingerprint,k.retired FROM identity.identity_command_id_claims k
  WHERE k.tenant_id=$1 AND k.purpose='identity.phone.password-reset-request'
  AND k.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64') LIMIT 1
 ) k ON true
 ORDER BY g.origin_command_id`
