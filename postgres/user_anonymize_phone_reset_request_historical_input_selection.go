package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePhoneResetRequestHistoricalInputCursor is bounded, in-process
// position, not authorization or an acknowledgement. Its raw key can belong
// to another recipient and is never exported. After a process restart begin
// with the zero cursor and repeat the already-idempotent exact retirements.
type UserAnonymizePhoneResetRequestHistoricalInputCursor struct{ position *historicalPhoneInputPosition }

type historicalPhoneInputPosition struct {
	scope     UserAnonymizeCascadeScope
	selection UserAnonymizePhoneResetRequestInputSelection
	command   identity.CommandID
	namespace [32]byte
	after     [16]byte
}

func (UserAnonymizePhoneResetRequestHistoricalInputCursor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetRequestHistoricalInputCursor(redacted)"))
}

func (UserAnonymizePhoneResetRequestHistoricalInputCursor) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (UserAnonymizePhoneResetRequestHistoricalInputCursor) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// UserAnonymizePhoneResetRequestHistoricalInputPage returns only originals the
// native codec authenticated for the admitted recipient. More describes the
// historical range, not the number of matches. Held discloses neither matches
// nor progress. An exhausted page is not proof of Password-family clearance.
type UserAnonymizePhoneResetRequestHistoricalInputPage struct {
	Originals []identity.CommandID
	Next      UserAnonymizePhoneResetRequestHistoricalInputCursor
	More      bool
	Held      bool
}

func (UserAnonymizePhoneResetRequestHistoricalInputPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePhoneResetRequestHistoricalInputPage(redacted)"))
}

func (UserAnonymizePhoneResetRequestHistoricalInputPage) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// ObserveUserAnonymizePhoneResetRequestHistoricalInputs visits at most limit
// historical mappings (1..16), plus one key for lookahead, in the exact
// configured namespace and admitted generation. The original owner must
// authenticate each attributable input; failures return no partial page.
// End the caller-owned bounded transaction before staging any retirement:
// retirement must lock its claim before acquiring the admission. Finish or
// retry this page's exact retirements before moving Next. No grant, receipt,
// persisted cursor, acknowledgement, or new custody is created.
func (c *Coordinator) ObserveUserAnonymizePhoneResetRequestHistoricalInputs(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizePhoneResetRequestInputSelection, after UserAnonymizePhoneResetRequestHistoricalInputCursor, limit int, owner RequestKeyPreparationContributor) (UserAnonymizePhoneResetRequestHistoricalInputPage, error) {
	var zero UserAnonymizePhoneResetRequestHistoricalInputPage
	invalid := identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_historical_input_selection"}
	if ctx == nil || nilQueryDependency(tx) || limit < 1 || limit > 16 {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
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
		return UserAnonymizePhoneResetRequestHistoricalInputPage{Held: true}, nil
	}

	matcher, native := owner.(phoneResetRequestHistoricalSubjectMatcher)
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return zero, invalid
	}
	namespace := c.requestNamespaceIdentity()
	cursor := []byte{}
	if prior := after.position; prior != nil {
		if prior.scope != scope || prior.selection != selection || prior.namespace != namespace || prior.command != admission.CommandID {
			return zero, invalid
		}
		cursor = prior.after[:]
	}
	if err := requireHistoricalPhoneInputCutoff(call, tx); err != nil {
		return zero, err
	}
	storage, err := readHistoricalPhoneInputStorage(call, tx)
	if err != nil {
		return zero, err
	}
	if err := requireHistoricalPhoneInputRange(call, tx, c.requestKeys.Namespace, namespace, storage); err != nil {
		return zero, err
	}
	keys, err := readHistoricalPhoneInputKeys(call, tx, c.requestKeys.Namespace, scope.TenantID, cursor, limit+1, storage)
	if err != nil {
		return zero, err
	}
	out := UserAnonymizePhoneResetRequestHistoricalInputPage{More: len(keys) > limit}
	if out.More {
		keys = keys[:limit]
		out.Next.position = &historicalPhoneInputPosition{scope: scope, selection: selection, command: admission.CommandID, namespace: namespace, after: keys[limit-1]}
	}
	for _, key := range keys {
		original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(key[:]))
		if err != nil {
			return zero, identity.UnavailableError{}
		}
		observed, err := c.observeHistoricalPhoneInput(call, tx, scope, original, owner, matcher, storage)
		if _, gone := errors.AsType[identity.ConflictError](err); gone {
			// The exact query excludes committed claims and inputs that were
			// already erased. Neither can become a fresh historical input.
			continue
		}
		if err != nil {
			return zero, err
		}
		if observed == UserAnonymizePhoneResetRequestHistoricalInputMatch {
			out.Originals = append(out.Originals, original)
		}
	}
	if err := call.Err(); err != nil {
		return zero, readFailure(call, err)
	}
	return out, nil
}

func readHistoricalPhoneInputKeys(ctx context.Context, tx pgx.Tx, namespace string, tenant identity.TenantID, after []byte, limit int, storage historicalPhoneInputStorage) ([][16]byte, error) {
	rows, err := tx.Query(ctx, storage.pageSQL(), namespace, string(tenant), after, limit)
	if err != nil {
		return nil, readFailure(ctx, err)
	}
	defer rows.Close()
	keys := make([][16]byte, 0, limit)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, readFailure(ctx, err)
		}
		if len(raw) != 16 || len(keys) == limit {
			return nil, identity.UnavailableError{}
		}
		keys = append(keys, [16]byte(raw))
	}
	if err := rows.Err(); err != nil || ctx.Err() != nil {
		return nil, readFailure(ctx, err)
	}
	return keys, nil
}

func requireHistoricalPhoneInputRange(ctx context.Context, tx pgx.Tx, namespace string, identityKey [32]byte, storage historicalPhoneInputStorage) error {
	query, predicate := historicalPhoneResetInputRangeReadySQL, historicalPhoneResetInputIndexPredicate
	if storage.index {
		query, predicate = historicalPhoneResetInputSuppressedRangeReadySQL, historicalPhoneResetInputSuppressedIndexPredicate
	}
	var ready bool
	if err := tx.QueryRow(ctx, query, predicate, namespace, identityKey[:]).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
		return readFailure(ctx, err)
	}
	return nil
}

var historicalPhoneResetInputIndexPredicate = `((actor_kind = 'service-account'::text) AND (method = 'POST'::text) AND ((route_id)::text = '` + phoneResetRequestOutputPurpose + `'::text) AND (phone_reset_request_preparation_subject_id IS NULL) AND (request_preparation_identity = decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `'::text, 'hex'::text)) AND (request_preparation_ciphertext IS NOT NULL) AND (request_preparation_erased_by IS NULL))`

const historicalPhoneResetInputRangeReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.request_key_mappings_phone_reset_historical_input')
 AND i.indrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='namespace'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)=$1
) AND EXISTS (
 SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.conname='identity_request_preparation_disposition_shape' AND c.contype='c' AND c.convalidated
) AND NOT EXISTS (SELECT 1 FROM identity.request_key_namespaces WHERE namespace=$2 AND key_identity<>$3)`

// Bound the number of raw keys before looking at claims or opening ciphertext.
// Attributing sparse or foreign recipients must not lengthen this range walk.
var historicalPhoneResetInputPageSQL = `SELECT command_id FROM identity.request_key_mappings
 WHERE namespace=$1 AND tenant_id=$2 AND command_id>$3 AND ` + historicalPhoneResetInputSelectionPredicate + `
 ORDER BY command_id LIMIT $4`
