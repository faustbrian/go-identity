package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeInputObservation describes only the retained
// keyed password-change input family in the caller's locked transaction.
// Zero with an error means unknown, never clearance. It contains no subject,
// command or ciphertext and grants no terminalization authority.
type UserAnonymizePasswordChangeInputObservation uint8

const (
	// UserAnonymizePasswordChangeInputObservationRemaining means at least one
	// exact committed native password-change input remains retained.
	UserAnonymizePasswordChangeInputObservationRemaining UserAnonymizePasswordChangeInputObservation = iota + 1
	// UserAnonymizePasswordChangeInputObservationClear means no live input in
	// this one family was found under the current admission and writer fence.
	UserAnonymizePasswordChangeInputObservationClear
	// UserAnonymizePasswordChangeInputObservationHeld means the current hold
	// prevented storage and material inspection; it is not clearance.
	UserAnonymizePasswordChangeInputObservationHeld
)

// ObserveUserAnonymizePasswordChangeInput observes only retained keyed
// password-change inputs, not output, native Password material, an
// acknowledgement, terminal authorization or account completion. The
// caller owns a finite primary transaction, retains its admission locks until
// commit/rollback and rolls back on error. Install both optional observation
// migration phases before use; they fence late prepared-input insertion and
// make absence independent of disposed history. No payload bytes leave SQL.
func ObserveUserAnonymizePasswordChangeInput(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizePasswordChangeInputObservation, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_input_observation"}
	if ctx == nil || selection.ID != passwordOutputConsumer {
		return 0, invalid
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, selection)
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, readFailure(call, err)
	}
	if admission.Held {
		return UserAnonymizePasswordChangeInputObservationHeld, nil
	}
	if err := requireUserAnonymizePasswordChangeInputObservationStorage(call, tx); err != nil {
		return 0, err
	}
	var committed, owned, native, present, shape bool
	err = tx.QueryRow(call, userAnonymizePasswordChangeInputObservationSQL,
		string(scope.TenantID), string(scope.UserID), passwordChangeInputPreparationIdentity[:]).Scan(&committed, &owned, &native, &present, &shape)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizePasswordChangeInputObservationClear, nil
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, nil)
	}
	if !committed || !owned || !native || !present || !shape {
		return 0, identity.UnavailableError{}
	}
	return UserAnonymizePasswordChangeInputObservationRemaining, nil
}

var passwordChangeInputRegistration = FeatureRegistration{
	Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
	Operation: identity.FeatureOperation{Owner: "identity/password", OperationID: passwordChangeOutputPurpose,
		SchemaID: "password-change", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
}

var passwordChangeInputPreparationIdentity = requestPreparationIdentity(passwordChangeInputRegistration)

func requireUserAnonymizePasswordChangeInputObservationStorage(ctx context.Context, tx pgx.Tx) error {
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{userAnonymizePasswordChangeInputObservationIndexReadySQL, nil},
		{userAnonymizeSignupMaterialIndexReadySQL, []any{"identity.commands", "identity.commands_pkey", []string{"tenant_id", "purpose", "command_id"}}},
		{userAnonymizeSignupMaterialIndexReadySQL, []any{"identity_password.replacements", "identity_password.replacements_pkey", []string{"tenant_id", "command_id"}}},
		{userAnonymizeSignupMaterialIndexReadySQL, []any{"identity.request_key_mappings", "identity.request_key_mappings_command_id_key", []string{"command_id"}}},
		{userAnonymizePasswordChangeInputObservationHistoryReadySQL, []any{passwordChangeInputCreationGuardBodySQL}},
	} {
		var ready bool
		if err := tx.QueryRow(ctx, query.sql, query.args...).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
			return readFailure(ctx, nil)
		}
	}
	return nil
}

// Native keyed preparation binds actor=subject before encryption
// (password/postgres/change_keyed_phase.go); restoration authenticates that
// immutable request binding (change_keyed_codec.go). Start with live mappings,
// not the unbounded replacement/disposed-input history. LEFT JOIN and projected
// custody predicates keep malformed, missing or foreign owners from looking
// like absence. One retained row already prevents clearance.
const userAnonymizePasswordChangeInputObservationSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),
 COALESCE(r.user_id=$2 AND r.purpose=m.route_id,false),
 COALESCE(m.request_preparation_identity=$3,false),m.request_preparation_ciphertext IS NOT NULL,
 m.request_preparation_erased_by IS NULL AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576
 FROM (SELECT tenant_id,actor_id,route_id,command_id,request_preparation_identity,
  request_preparation_ciphertext,request_preparation_erased_by
  FROM identity.request_key_mappings
  WHERE tenant_id=$1 AND actor_id=$2 AND actor_kind='user' AND method='POST'
  AND route_id='` + passwordChangeOutputPurpose + `' AND request_preparation_ciphertext IS NOT NULL
  ORDER BY command_id LIMIT 1) m
 LEFT JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
 LEFT JOIN identity_password.replacements r ON (r.tenant_id,r.command_id)=(m.tenant_id,m.command_id)`

const userAnonymizePasswordChangeInputObservationIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.request_key_mappings_password_change_live_input')
 AND i.indrelid=pg_catalog.to_regclass('identity.request_key_mappings')
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND NOT i.indisunique AND NOT i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indexprs IS NULL AND i.indoption::text='0 0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='actor_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='((actor_kind = ''user''::text) AND (method = ''POST''::text) AND ((route_id)::text = ''identity.password.change''::text) AND (request_preparation_ciphertext IS NOT NULL))'
)`

const userAnonymizePasswordChangeInputObservationHistoryReadySQL = `SELECT
 NOT EXISTS (SELECT 1 FROM (VALUES ('identity.request_key_mappings'),('identity.commands'),('identity_password.replacements')) required(name)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=pg_catalog.to_regclass(required.name)
   AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND c.conname='identity_request_preparation_disposition_shape' AND c.contype='c' AND c.convalidated)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_password_change_input_creation()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql'
  AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$1)
 AND NOT EXISTS (SELECT 1 FROM (VALUES
  ('request_key_mapping_password_change_input_admission',7,'identity.guard_password_change_input_creation()'),
  ('request_key_mapping_password_change_guard',19,'identity.guard_password_change_input_disposition()'),
  ('request_key_mapping_immutable',42,'identity.request_key_immutable()')) required(name,kind,function)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND t.tgname=required.name
   AND t.tgfoid=pg_catalog.to_regprocedure(required.function) AND t.tgtype=required.kind
   AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
   AND (required.kind<>7 OR t.tgqual IS NULL)
   AND t.tgnargs=0 AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0
   AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred))`
