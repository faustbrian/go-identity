package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type userAnonymizeSignupMaterialObservation uint8

const (
	userAnonymizeSignupMaterialRemaining userAnonymizeSignupMaterialObservation = iota + 1
	userAnonymizeSignupMaterialClear
	userAnonymizeSignupMaterialHeld
)

// Clear is only a provisional signup-input/output observation in the caller's
// locked primary transaction, never a Password acknowledgement. The caller
// retains the admission locks through commit or rollback and rolls back on
// every error. Other Password preparation families remain outside this leaf.
func observeUserAnonymizeSignupMaterial(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (userAnonymizeSignupMaterialObservation, error) {
	if ctx == nil || selection.ID != passwordOutputConsumer {
		return 0, identity.InvalidInputError{Field: "user_anonymize_signup_material"}
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, identity.InvalidInputError{Field: "user_anonymize_signup_material"}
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
		return userAnonymizeSignupMaterialHeld, nil
	}
	if err := requireUserAnonymizeSignupMaterialStorage(call, tx); err != nil {
		return 0, err
	}
	output, err := readUserAnonymizeSignupOutputPresence(call, tx, scope)
	if err != nil {
		return 0, err
	}
	// Do not OR SQL predicates or return early on retained output: independent
	// selected input history must remain available even when output remains.
	input, err := readUserAnonymizeSignupInputPresence(call, tx, scope)
	if err != nil {
		return 0, err
	}
	if output || input {
		return userAnonymizeSignupMaterialRemaining, nil
	}
	return userAnonymizeSignupMaterialClear, nil
}

func readUserAnonymizeSignupOutputPresence(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (bool, error) {
	var found, committed, present, declared bool
	var profile *int16
	var started, provenance, cascade, generation *string
	err := tx.QueryRow(ctx, userAnonymizeSignupOutputObservationSQL, string(scope.TenantID), string(scope.UserID)).Scan(
		&found, &committed, &present, &declared, &profile, &started, &provenance, &cascade, &generation)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil || ctx.Err() != nil {
		return false, readFailure(ctx, nil)
	}
	if !found || !committed {
		return false, identity.UnavailableError{}
	}
	if profile == nil && started == nil && !present && provenance == nil && cascade == nil && generation == nil {
		return false, nil
	}
	if !declared || profile == nil || *profile < 1 || *profile > 4 || !signupMaterialCanonicalVersion(started) {
		return false, identity.UnavailableError{}
	}
	if present {
		if provenance == nil || *provenance != *started || cascade != nil || generation != nil {
			return false, identity.UnavailableError{}
		}
		return true, nil
	}
	if provenance != nil || cascade == nil || !signupMaterialCanonicalVersion(generation) {
		return false, identity.UnavailableError{}
	}
	if _, err := identity.ParseCascadeID(*cascade); err != nil {
		return false, identity.UnavailableError{}
	}
	// A valid historical marker explains absent ciphertext; it is not evidence
	// that the current generation or any other Password family is complete.
	return false, nil
}

func signupMaterialCanonicalVersion(version *string) bool {
	if version == nil {
		return false
	}
	value, err := strconv.ParseUint(*version, 10, 64)
	return err == nil && value != 0 && strconv.FormatUint(value, 10) == *version
}

func readUserAnonymizeSignupInputPresence(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (bool, error) {
	var committed, mapped, scoped, declared, native, present, erased, recovery, shape bool
	err := tx.QueryRow(ctx, userAnonymizeSignupInputObservationSQL, string(scope.TenantID), string(scope.UserID), signupInputPreparationIdentity[:]).Scan(
		&committed, &mapped, &scoped, &declared, &native, &present, &erased, &recovery, &shape)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil || ctx.Err() != nil {
		return false, readFailure(ctx, nil)
	}
	if !committed || !shape {
		return false, identity.UnavailableError{}
	}
	if !mapped {
		return false, nil
	}
	if !scoped {
		return false, identity.UnavailableError{}
	}
	if !declared && !present && !erased && !recovery {
		return false, nil
	}
	if !native || present == erased || recovery != erased {
		return false, identity.UnavailableError{}
	}
	return present, nil
}

func requireUserAnonymizeSignupMaterialStorage(ctx context.Context, tx pgx.Tx) error {
	// These are the existing native uniqueness owners, not new discovery
	// indexes. Missing history must fail even for an empty registration subject.
	for _, index := range []struct {
		table, name string
		keys        []string
	}{
		{"registration_bindings", "registration_bindings_tenant_id_user_id_key", []string{"tenant_id", "user_id"}},
		{"commands", "commands_pkey", []string{"tenant_id", "purpose", "command_id"}},
		{"request_key_mappings", "request_key_mappings_command_id_key", []string{"command_id"}},
	} {
		var ready bool
		if err := tx.QueryRow(ctx, userAnonymizeSignupMaterialIndexReadySQL, "identity."+index.table, "identity."+index.name, index.keys).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
			return readFailure(ctx, nil)
		}
	}
	for _, history := range []struct {
		table                          string
		columns, validated             []string
		additionalConstraint, function string
		triggers                       []string
	}{
		{"registration_bindings", []string{"tenant_id", "purpose", "command_id", "user_id"}, []string{}, "", "", []string{}},
		{"commands", []string{"tenant_id", "purpose", "command_id", "state", "terminal_class", "command_plan", "preparation_profile", "preparation_started_generation", "preparation_ciphertext_generation", "preparation_ciphertext", "signup_output_erased_cascade_id", "signup_output_erased_generation"},
			[]string{"identity_preparation_shape", "identity_signup_output_disposition_shape"}, "", "identity.guard_signup_output_disposition()", []string{"identity_signup_output_disposition_insert", "identity_signup_output_disposition_update"}},
		// The published signup-input migration intentionally leaves its new
		// recovery-shape check NOT VALID; the exact row shape is checked above.
		{"request_key_mappings", []string{"tenant_id", "route_id", "command_id", "method", "request_preparation_identity", "request_preparation_ciphertext", "request_preparation_erased_by", "signup_input_recovery_ciphertext"},
			[]string{"identity_request_preparation_disposition_shape"}, "identity_signup_input_recovery_shape", "identity.guard_signup_input_disposition()", []string{"request_key_mapping_signup_guard"}},
	} {
		var ready bool
		if err := tx.QueryRow(ctx, userAnonymizeSignupMaterialHistoryReadySQL, "identity."+history.table, history.columns, history.validated,
			history.additionalConstraint, history.function, history.triggers).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
			return readFailure(ctx, nil)
		}
	}
	return nil
}

// Registration binds the subject; the ingress actor is deliberately not a
// subject predicate. LEFT JOIN preserves broken original custody as an error
// instead of allowing an inner join to turn corruption into an absent signup.
const userAnonymizeSignupOutputObservationSQL = `SELECT c.command_id IS NOT NULL,
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.signup_output_erased_cascade_id,c.signup_output_erased_generation::text
 FROM identity.registration_bindings b
 LEFT JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='` + signupOutputPurpose + `'`

const userAnonymizeSignupInputObservationSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),m.command_id IS NOT NULL,
 COALESCE((m.tenant_id,m.route_id,m.method)=(b.tenant_id,b.purpose,'POST'),false),
 m.request_preparation_identity IS NOT NULL,COALESCE(m.request_preparation_identity=$3,false),
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by IS NOT NULL,m.signup_input_recovery_ciphertext IS NOT NULL,
 (m.request_preparation_ciphertext IS NULL OR octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576)
 AND (m.request_preparation_erased_by IS NULL OR (octet_length(m.request_preparation_erased_by)=16
  AND m.request_preparation_erased_by<>m.command_id AND m.request_preparation_erased_by<>decode(repeat('00',16),'hex')))
 AND (m.signup_input_recovery_ciphertext IS NULL OR octet_length(m.signup_input_recovery_ciphertext) BETWEEN 1 AND 4096)
 FROM identity.registration_bindings b
 LEFT JOIN identity.commands c USING(tenant_id,purpose,command_id)
 LEFT JOIN identity.request_key_mappings m ON m.command_id=b.command_id
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='` + signupOutputPurpose + `'`

const userAnonymizeSignupMaterialIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indrelid=pg_catalog.to_regclass($1) AND i.indexrelid=pg_catalog.to_regclass($2)
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND i.indisunique AND NOT i.indisexclusion AND i.indimmediate
 AND i.indnkeyatts=cardinality($3::text[]) AND i.indnatts=i.indnkeyatts AND i.indexprs IS NULL AND i.indpred IS NULL
 AND NOT EXISTS (SELECT 1 FROM unnest($3::text[]) WITH ORDINALITY AS required(name,position)
  WHERE pg_catalog.pg_get_indexdef(i.indexrelid,required.position::integer,true)<>required.name)
)`

const userAnonymizeSignupMaterialHistoryReadySQL = `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid=pg_catalog.to_regclass($1)
  AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity)
 AND NOT EXISTS (SELECT 1 FROM unnest($2::text[]) required(name)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass($1)
   AND a.attname=required.name AND a.attnum>0 AND NOT a.attisdropped))
 AND NOT EXISTS (SELECT 1 FROM unnest($3::text[]) required(name)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1)
   AND c.conname=required.name AND c.contype='c' AND c.convalidated))
 AND ($4::text='' OR EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1)
  AND c.conname=$4 AND c.contype='c'))
 AND NOT EXISTS (SELECT 1 FROM unnest($6::text[]) required(name)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass($1)
   AND t.tgname=required.name AND t.tgfoid=pg_catalog.to_regprocedure(NULLIF($5::text,''))
   AND t.tgtype=CASE WHEN required.name='identity_signup_output_disposition_insert' THEN 7 ELSE 19 END
   AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')))`
