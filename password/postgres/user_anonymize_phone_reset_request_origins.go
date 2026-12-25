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

// UserAnonymizePhoneResetRequestOriginPage inspects 1..32 original grant
// candidates after an optional canonical CommandID. Ordering is Capability's
// native PostgreSQL C-collation text index, not decoded binary or issue time.
type UserAnonymizePhoneResetRequestOriginPage struct {
	After identity.CommandID
	Limit int
}

// UserAnonymizePhoneResetRequestOrigins projects still-retained generated
// outputs from one bounded candidate window. NextCursor is the last candidate
// examined for output, even when Commands is empty, never the unprocessed
// lookahead. Drained explicitly means no further candidate existed at this
// page's snapshot; it never acknowledges account cleanup. Held pages carry no
// inspection, cursor or drained claim. Every error returns the zero result.
//
// Commands are candidates, not permission or proof of ability to erase. The
// separately selected kernel eraser independently authenticates the exact
// original known-user claim, final plan and grant before any disposition.
type UserAnonymizePhoneResetRequestOrigins struct {
	Commands   []identity.CommandID
	NextCursor identity.CommandID
	Drained    bool
	Held       bool
}

// Format keeps pseudonymous original command identifiers out of diagnostics.
func (UserAnonymizePhoneResetRequestOrigins) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.UserAnonymizePhoneResetRequestOrigins(redacted)")
}

// ListUserAnonymizePhoneResetRequestOrigins discovers only phone-reset request
// output candidates belonging to the admitted original account. It borrows a
// finite primary transaction and locks the live pending cascade, user, hold and
// frozen password consumer contract before inspecting indexes or originals.
// Holds return no progress, including before index/schema rollout. Install the
// kernel phone-request output history and Capability's optional phone reset
// origin index first; absent or unsupported indexes fail closed.
//
// Each page first bounds the native grant range to Limit+1, then reads original
// command and claim metadata by exact keys. Consumed/expired/revoked grants
// retain their original meaning. Valid no-output and disposed originals advance
// the candidate cursor without being emitted; any relational custody mismatch
// fails the entire page. No ciphertext, private plan decoder, fallback scan,
// marker, acknowledgement or new authority is exposed. Retain admission locks
// through commit/rollback, roll back on error, and do not infer lifecycle
// completion from Drained. No transaction or resource ownership is transferred.
func (r *Repository) ListUserAnonymizePhoneResetRequestOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, error) {
	origins, _, err := r.listCountedUserAnonymizePhoneResetRequestOrigins(ctx, tx, scope, selection, page)
	return origins, err
}

// The durable output adapter needs the inspected candidate count, including
// absent/disposed originals omitted from Commands, but not the lookahead.
func (r *Repository) listCountedUserAnonymizePhoneResetRequestOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, int, error) {
	var zero UserAnonymizePhoneResetRequestOrigins
	cursor, err := phoneResetRequestOriginCursor(page)
	if ctx == nil || !r.configuredWriter() || err != nil {
		return zero, 0, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return zero, 0, password.ErrPasswordWork
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return zero, 0, err
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, 0, err
	}
	if err := bounded.Err(); err != nil {
		return zero, 0, err
	}
	if admission.Held {
		return UserAnonymizePhoneResetRequestOrigins{Held: true}, 0, nil
	}
	var ready bool
	if err := tx.QueryRow(bounded, userAnonymizePhoneResetRequestOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		return zero, 0, readerFailure(bounded)
	}
	rows, err := tx.Query(bounded, userAnonymizePhoneResetRequestOriginsSQL, string(scope.TenantID), string(scope.UserID), cursor, int32(page.Limit+1))
	if err != nil {
		return zero, 0, readerFailure(bounded)
	}
	defer rows.Close()
	return collectCountedPhoneResetRequestOrigins(bounded, rows, page)
}

func phoneResetRequestOriginCursor(page UserAnonymizePhoneResetRequestOriginPage) (string, error) {
	if page.Limit < 1 || page.Limit > 32 {
		return "", password.ErrPasswordWork
	}
	if page.After != "" {
		if _, err := identity.ParseCommandID(string(page.After)); err != nil {
			return "", password.ErrPasswordWork
		}
	}
	return string(page.After), nil
}

func collectPhoneResetRequestOrigins(ctx context.Context, rows pgx.Rows, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, error) {
	origins, _, err := collectCountedPhoneResetRequestOrigins(ctx, rows, page)
	return origins, err
}

func collectCountedPhoneResetRequestOrigins(ctx context.Context, rows pgx.Rows, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, int, error) {
	var zero UserAnonymizePhoneResetRequestOrigins
	result := UserAnonymizePhoneResetRequestOrigins{Drained: true}
	previous := string(page.After)
	inspected := 0
	for rows.Next() {
		var raw string
		var exact, retained bool
		if err := rows.Scan(&raw, &exact, &retained); err != nil {
			return zero, 0, readerFailure(ctx)
		}
		id, err := identity.ParseCommandID(raw)
		// Canonical IDs are ASCII. The verified native C-collation index has
		// this same byte-text ordering, unlike the decoded binary commands.
		if err != nil || raw <= previous || !exact {
			return zero, 0, password.ErrPasswordWork
		}
		previous = raw
		inspected++
		if inspected > page.Limit {
			if inspected != page.Limit+1 {
				return zero, 0, password.ErrPasswordWork
			}
			result.Drained = false
			continue
		}
		result.NextCursor = id
		if retained {
			result.Commands = append(result.Commands, id)
		}
	}
	if rows.Err() != nil {
		return zero, 0, readerFailure(ctx)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, 0, err
	}
	return result, min(inspected, page.Limit), nil
}

// Materialize the native indexed range BEFORE checking original journals.
// Otherwise a dense run of disposed originals could turn LIMIT into an
// unbounded scan. LATERAL LIMIT 1 keeps each exact-key metadata read bounded;
// original keys are unique and disagreement is returned, never filtered away.
const userAnonymizePhoneResetRequestOriginsSQL = `WITH candidates AS MATERIALIZED (
 SELECT g.origin_command_id,g.origin_fingerprint,g.origin_generation
 FROM public.capability_identity_one_use g
 WHERE g.tenant_id=$1 AND g.subject_id=$2
 AND g.purpose='identity.phone.password-reset-complete'
 AND g.subject_id IS NOT NULL AND g.origin_command_id IS NOT NULL AND g.origin_command_id>$3
 ORDER BY g.origin_command_id LIMIT $4
)
SELECT g.origin_command_id,
 COALESCE(c.state='committed' AND c.terminal_class='committed' AND c.plan_present
 AND k.fingerprint IS NOT NULL AND NOT k.retired AND k.fingerprint=g.origin_fingerprint AND c.generation=g.origin_generation
 AND (
  (c.preparation_profile IS NULL AND c.preparation_started_generation IS NULL
   AND NOT c.output_present AND c.preparation_ciphertext_generation IS NULL
   AND c.phone_reset_request_output_erased_cascade_id IS NULL AND c.phone_reset_request_output_erased_generation IS NULL)
  OR (c.preparation_profile=2 AND c.preparation_started_generation IS NOT NULL AND (
   (c.output_present AND c.preparation_ciphertext_generation=c.preparation_started_generation
    AND c.phone_reset_request_output_erased_cascade_id IS NULL AND c.phone_reset_request_output_erased_generation IS NULL)
   OR (NOT c.output_present AND c.preparation_ciphertext_generation IS NULL
    AND c.phone_reset_request_output_erased_cascade_id IS NOT NULL AND c.phone_reset_request_output_erased_generation IS NOT NULL)
  ))
 ),false),
 COALESCE(c.preparation_profile=2 AND c.preparation_started_generation IS NOT NULL
 AND c.output_present AND c.preparation_ciphertext_generation=c.preparation_started_generation
 AND c.phone_reset_request_output_erased_cascade_id IS NULL AND c.phone_reset_request_output_erased_generation IS NULL,false)
 FROM candidates g
 LEFT JOIN LATERAL (
  SELECT j.state,j.terminal_class,j.command_plan IS NOT NULL AS plan_present,j.generation,j.preparation_profile,j.preparation_started_generation,
   j.preparation_ciphertext IS NOT NULL AS output_present,j.preparation_ciphertext_generation,
   j.phone_reset_request_output_erased_cascade_id,j.phone_reset_request_output_erased_generation
  FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-request'
  AND j.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64') LIMIT 1
 ) c ON true
 LEFT JOIN LATERAL (
  SELECT k.fingerprint,k.retired FROM identity.identity_command_id_claims k
  WHERE k.tenant_id=$1 AND k.purpose='identity.phone.password-reset-request'
  AND k.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64') LIMIT 1
 ) k ON true
 ORDER BY g.origin_command_id`

// Match the exact Capability-owned opt-in btree, including native C-collation
// keys. A differently ordered or filtered index cannot justify this cursor.
const userAnonymizePhoneResetRequestOriginsIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_identity_one_use_phone_password_reset_origin_idx')
 AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[1]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[2]='pg_catalog."C"'::pg_catalog.regcollation
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='subject_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='origin_command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='((purpose = ''identity.phone.password-reset-complete''::text) AND (subject_id IS NOT NULL) AND (origin_command_id IS NOT NULL))'
)`
