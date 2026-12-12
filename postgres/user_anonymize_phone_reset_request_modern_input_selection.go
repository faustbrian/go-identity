package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetRequestModernInputPage is a snapshot observation, not
// permission to retire an original or evidence of clearance. Originals holds
// only unclaimed candidates. NextAfter advances over every inspected mapping,
// even a page of already claimed originals. It is returned only when More is
// true. Held exposes no candidates or progress. Retry a failed retirement
// before moving this cursor; claim status may change after observation.
type UserAnonymizePhoneResetRequestModernInputPage struct {
	Originals []identity.CommandID
	NextAfter identity.CommandID
	More      bool
	Held      bool
}

func (UserAnonymizePhoneResetRequestModernInputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetRequestModernInputPage(redacted)"))
}

// ObserveUserAnonymizePhoneResetRequestModernInputs inspects at most limit+1
// immutable modern mappings in canonical native command-key order. Begin with
// an empty cursor. A current hold prevents all mapping/index inspection. The
// caller owns the bounded primary transaction; finish it before starting any
// retirement, which must acquire its command claim before the subject locks.
// This method reads no ciphertext, claims nothing and proves no completeness.
func (c *Coordinator) ObserveUserAnonymizePhoneResetRequestModernInputs(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePhoneResetRequestInputSelection, after identity.CommandID, limit int) (UserAnonymizePhoneResetRequestModernInputPage, error) {
	var zero UserAnonymizePhoneResetRequestModernInputPage
	invalid := identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_modern_input_selection"}
	if ctx == nil || nilQueryDependency(tx) || limit < 1 || limit > 32 {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	cursor := []byte{}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, invalid
		}
		cursor, _ = base64.RawURLEncoding.Strict().DecodeString(string(after))
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readFailure(call, err)
	}
	if admission.Held {
		return UserAnonymizePhoneResetRequestModernInputPage{Held: true}, nil
	}
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !c.requestKeys.PhonePasswordResetRequestPreparationProvenance {
		return zero, invalid
	}
	namespaceIdentity := c.requestNamespaceIdentity()
	var ready bool
	if err := tx.QueryRow(call, modernPhoneResetInputSelectionReadySQL, modernPhoneResetInputIndexPredicate,
		modernPhoneResetInputProvenanceGuardBody(), c.requestKeys.Namespace, namespaceIdentity[:]).Scan(&ready); err != nil || !ready || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	rows, err := tx.Query(call, observeModernPhoneResetInputsSQL, c.requestKeys.Namespace, string(scope.TenantID), string(scope.UserID), cursor, limit+1)
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer rows.Close()
	var out UserAnonymizePhoneResetRequestModernInputPage
	var last identity.CommandID
	for i := 0; rows.Next(); i++ {
		var raw []byte
		var unclaimed bool
		if err := rows.Scan(&raw, &unclaimed); err != nil {
			return zero, readFailure(call, err)
		}
		original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
		if err != nil || i > limit {
			return zero, identity.UnavailableError{}
		}
		if i == limit {
			out.NextAfter, out.More = last, true
			continue
		}
		last = original
		if unclaimed {
			out.Originals = append(out.Originals, original)
		}
	}
	if err := rows.Err(); err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	return out, nil
}

func modernPhoneResetInputProvenanceGuardBody() string {
	_, body, _ := strings.Cut(phoneResetRequestPreparationProvenanceSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

var modernPhoneResetInputIndexPredicate = `((actor_kind = 'service-account'::text) AND (method = 'POST'::text) AND ((route_id)::text = '` + phoneResetRequestOutputPurpose + `'::text) AND (phone_reset_request_preparation_subject_id IS NOT NULL) AND (request_preparation_identity = decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `'::text, 'hex'::text)) AND (request_preparation_ciphertext IS NOT NULL) AND (request_preparation_erased_by IS NULL))`

const modernPhoneResetInputSelectionReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.request_key_mappings_phone_reset_modern_input')
 AND i.indrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=4 AND i.indnatts=4 AND i.indexprs IS NULL AND i.indoption::text='0 0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='namespace'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='phone_reset_request_preparation_subject_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,4,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)=$1
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND t.tgname='request_key_mapping_phone_reset_preparation_subject'
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_subject()')
 AND t.tgtype=23 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND p.prosrc=$2 AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.conname='identity_phone_reset_request_preparation_provenance_shape' AND c.contype='c' AND c.convalidated
) AND NOT EXISTS (
 SELECT 1 FROM unnest(ARRAY['identity.request_key_mappings','identity.request_key_namespaces','identity.identity_command_id_claims']) required(name)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class r WHERE r.oid=pg_catalog.to_regclass(required.name)
  AND r.relkind='r' AND NOT r.relrowsecurity AND NOT r.relforcerowsecurity)
) AND NOT EXISTS (SELECT 1 FROM identity.request_key_namespaces n WHERE n.namespace=$3 AND n.key_identity<>$4)`

// Page first so filtering claimed originals cannot turn a small request into
// an unbounded walk through a busy subject's older preparations. The lateral
// lookup is an exact probe of the existing global claim primary key.
var observeModernPhoneResetInputsSQL = `WITH page AS MATERIALIZED (
 SELECT command_id FROM identity.request_key_mappings
 WHERE namespace=$1 AND tenant_id=$2 AND phone_reset_request_preparation_subject_id=$3 AND command_id>$4
 AND ` + modernPhoneResetInputSelectionPredicate + ` ORDER BY command_id LIMIT $5
)
SELECT page.command_id, claim.command_id IS NULL FROM page
LEFT JOIN LATERAL (SELECT c.command_id FROM identity.identity_command_id_claims c WHERE c.command_id=page.command_id LIMIT 1) claim ON true
ORDER BY page.command_id`
