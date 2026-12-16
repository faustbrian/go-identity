package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeOutputLegacyAttribution describes attribution of
// one exact original only. Zero with an error is unknown, never absence or
// clearance. No result acknowledges cleanup or completion of any inventory.
type UserAnonymizePasswordChangeOutputLegacyAttribution uint8

const (
	// UserAnonymizePasswordChangeOutputLegacyAttributionStaged stages the
	// original native subject or confirms that same immutable attribution.
	// The caller must commit before treating a new attribution as durable.
	UserAnonymizePasswordChangeOutputLegacyAttributionStaged UserAnonymizePasswordChangeOutputLegacyAttribution = iota + 1
	// UserAnonymizePasswordChangeOutputLegacyAttributionHeld withholds all
	// original output inspection and mutation under the current legal hold.
	UserAnonymizePasswordChangeOutputLegacyAttributionHeld
)

// Format withholds the original's attribution disposition in diagnostics.
func (UserAnonymizePasswordChangeOutputLegacyAttribution) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.UserAnonymizePasswordChangeOutputLegacyAttribution(redacted)"))
}

// StageUserAnonymizePasswordChangeOutputLegacyAttribution attributes one
// legitimate pre-expansion retained output using the original live claim and
// immutable native keyed mapping. Pending and unattached originals are eligible;
// neither a replacement nor a terminal outcome is required. Prepared-input
// erasure does not remove its immutable native identity or subject binding.
// Missing, foreign or unqualified original custody returns Unavailable, never
// an absent/clear result, and stages no attribution.
//
// Install UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource
// explicitly first. Call first in a finite primary transaction with no prior
// locks, use it serially, and retain all locks through commit/rollback. This
// preserves the native claim-before-root-before-journal order. The caller owns
// the transaction and must roll it back on every error. A current hold returns
// opaque Held before inspecting output or selected physical history.
//
// Only the subject column may change. No generated/input ciphertext is returned
// or opened; the original generation, receipt, execution, disposal markers,
// progress, current credential and admission remain unchanged. After uncertain
// commit, retry this exact original/scope in a fresh transaction. An already
// matching attribution remains Staged even if an independent owner later
// disposes its output; this is not a material-absence claim. This operation
// supplies no discovery, backfill loop, completeness validation or default use.
func StageUserAnonymizePasswordChangeOutputLegacyAttribution(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizePasswordChangeOutputSelection) (UserAnonymizePasswordChangeOutputLegacyAttribution, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_output_legacy_attribution"}
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if ctx == nil || nilQueryDependency(tx) {
		return 0, invalid
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, invalid
	}
	shape := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, originalErr := identity.ParseCommandID(string(original))
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	if shape.Validate(scope.TenantID) != nil || originalErr != nil || cascadeErr != nil || scope.Generation == 0 ||
		selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) || selection.RetentionPolicyVersion == 0 {
		return 0, invalid
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var tenant, purpose *string
	var retired bool
	err := tx.QueryRow(call, lockPasswordChangeOutputLegacyAttributionClaimSQL, key).Scan(&tenant, &purpose, &retired)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.UnavailableError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if retired || tenant == nil || *tenant != string(scope.TenantID) || purpose == nil || *purpose != passwordChangeOutputPurpose {
		return 0, identity.UnavailableError{}
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return 0, err
	}
	if admission.Held {
		return UserAnonymizePasswordChangeOutputLegacyAttributionHeld, nil
	}
	var ready bool
	if err := tx.QueryRow(call, passwordChangeOutputLegacyAttributionStorageReadySQL,
		passwordChangeOutputLegacyAttributionGuardBody(), passwordChangeOutputLegacyAttributionDispositionBodySQL).Scan(&ready); err != nil || !ready || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	var subject *string
	var native, prepared, retained bool
	err = tx.QueryRow(call, lockPasswordChangeOutputLegacyAttributionSQL,
		string(scope.TenantID), key, string(scope.UserID), passwordChangeInputPreparationIdentity[:]).Scan(&subject, &native, &prepared, &retained)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.UnavailableError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if !native || !prepared || subject != nil && *subject != string(scope.UserID) {
		return 0, identity.UnavailableError{}
	}
	if subject != nil {
		return UserAnonymizePasswordChangeOutputLegacyAttributionStaged, nil
	}
	if !retained {
		return 0, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, attributePasswordChangeOutputLegacySQL, string(scope.TenantID), key, string(scope.UserID))
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return 0, identity.UnavailableError{}
	}
	return UserAnonymizePasswordChangeOutputLegacyAttributionStaged, nil
}

const lockPasswordChangeOutputLegacyAttributionClaimSQL = `SELECT tenant_id::text,purpose,retired
 FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`

// Original claim and current root admission are already locked. Mapping
// attribution fields are immutable even after input disposal; do not require
// retained input or lock a foreign subject's mapping after locking this root.
const lockPasswordChangeOutputLegacyAttributionSQL = `SELECT j.password_change_output_subject_id,
 COALESCE(r.tenant_id=j.tenant_id AND r.actor_id=$3 AND r.actor_kind='user' AND r.method='POST'
  AND r.route_id=j.purpose AND r.request_preparation_identity=$4,false),
 COALESCE(j.preparation_profile IN (2,4) AND j.preparation_started_generation IS NOT NULL
  AND ((j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL)
   OR (j.preparation_ciphertext_generation=j.preparation_started_generation
    AND octet_length(j.preparation_ciphertext) BETWEEN 1 AND 1048576)),false),
 j.preparation_ciphertext IS NOT NULL
 FROM identity.commands j LEFT JOIN identity.request_key_mappings r ON r.command_id=j.command_id
 WHERE j.tenant_id=$1 AND j.purpose='` + passwordChangeOutputPurpose + `' AND j.command_id=$2
 FOR UPDATE OF j`

const attributePasswordChangeOutputLegacySQL = `UPDATE identity.commands SET password_change_output_subject_id=$3
 WHERE tenant_id=$1 AND purpose='` + passwordChangeOutputPurpose + `' AND command_id=$2
 AND password_change_output_subject_id IS NULL AND preparation_ciphertext IS NOT NULL`

// This verifies the selected transition, not inventory completeness. No index
// range or application history is scanned to qualify this point operation.
const passwordChangeOutputLegacyAttributionStorageReadySQL = `SELECT
 NOT EXISTS (SELECT 1 FROM (VALUES
  ('identity.guard_password_change_output_attribution()',$1::text),
  ('identity.require_password_change_output_legacy_attribution(identity.commands,identity.commands)',$2::text)) required(name,body)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
   WHERE p.oid=pg_catalog.to_regprocedure(required.name) AND NOT p.prosecdef
   AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
   AND p.prosrc=required.body))
 AND NOT EXISTS (SELECT 1 FROM (VALUES
  ('identity_password_change_output_attribution_insert',7),
  ('identity_password_change_output_attribution_update',19)) required(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname=required.name
   AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_password_change_output_attribution()')
   AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=required.kind
   AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgparentid=0 AND t.tgconstraint=0
   AND NOT t.tgdeferrable AND NOT t.tginitdeferred))`
