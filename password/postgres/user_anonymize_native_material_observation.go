package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

type userAnonymizeNativeMaterialObservation uint8

const (
	userAnonymizeNativeMaterialRemaining userAnonymizeNativeMaterialObservation = iota + 1
	userAnonymizeNativeMaterialClear
	userAnonymizeNativeMaterialHeld
)

// observeUserAnonymizeNativeMaterial is only the native Password component of
// a future full residue gate. Like session's hasAnonymizedSessionResidue, it
// observes live payloads under the exact current admission, not historical
// tombstones or another worker's drained count. Old disposed generations remain
// historical custody; their markers are not evidence for this generation.
//
// The caller owns the finite primary transaction and must retain its admission
// locks through commit/rollback. Clear is provisional in that transaction and
// says nothing about kernel-owned preparation inputs/outputs, acknowledgements,
// other consumers or account completion. Every error returns unknown and
// requires rollback. No payload bytes, progress or durable evidence are read
// or written; a current hold prevents even physical-history inspection.
func (r *Repository) observeUserAnonymizeNativeMaterial(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection) (userAnonymizeNativeMaterialObservation, error) {
	if ctx == nil || !r.configuredWriter() {
		return 0, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, password.ErrPasswordWork
	}
	call, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return 0, err
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, err
	}
	if admission.Held {
		return userAnonymizeNativeMaterialHeld, nil
	}
	if err := requireUserAnonymizeNativeMaterialStorage(call, tx); err != nil {
		return 0, err
	}
	var remaining bool
	if err := tx.QueryRow(call, userAnonymizeNativeMaterialResidueSQL, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil || call.Err() != nil {
		// Scalar existence always returns one row. Missing or corrupt selected
		// history is unavailable, never evidence of an empty native inventory.
		return 0, readerFailure(call)
	}
	if remaining {
		return userAnonymizeNativeMaterialRemaining, nil
	}
	return userAnonymizeNativeMaterialClear, nil
}

func requireUserAnonymizeNativeMaterialStorage(ctx context.Context, tx pgx.Tx) error {
	// Verify every selected physical family before looking for residue, even
	// when an earlier family would already prevent native clearance.
	for _, family := range []struct {
		table, payload, constraint, guard, body string
	}{
		{"credentials", "encoded_hash", "credentials_user_anonymize_material", "", ""},
		{"signin_records", "record", "signin_records_user_anonymize_payload", "signin_record_disposition", userAnonymizeSigninRecordGuardBodySQL},
		{"reauthentication_records", "record", "reauthentication_records_user_anonymize_payload", "reauthentication_record_disposition", userAnonymizeReauthenticationRecordGuardBodySQL},
		{"mfa_primary_records", "record", "mfa_primary_records_user_anonymize_payload", "mfa_primary_record_disposition", userAnonymizeMFAPrimaryRecordGuardBodySQL},
	} {
		var ready bool
		if err := tx.QueryRow(ctx, userAnonymizeNativeMaterialHistoryReadySQL,
			"identity_password."+family.table, family.payload, family.constraint, family.guard, family.body).Scan(&ready); err != nil || !ready || identity.CallerCause(ctx) != nil {
			return readerFailure(ctx)
		}
	}
	for _, query := range []string{
		userAnonymizeNativeCredentialIndexReadySQL,
		userAnonymizeSigninRecordOriginsIndexReadySQL,
		userAnonymizeReauthenticationRecordOriginsIndexReadySQL,
		userAnonymizeMFAPrimaryOriginsIndexReadySQL,
	} {
		var ready bool
		if err := tx.QueryRow(ctx, query).Scan(&ready); err != nil || !ready || identity.CallerCause(ctx) != nil {
			return readerFailure(ctx)
		}
	}
	return nil
}

// The nullable payload, validated disposition constraint and immutable-record
// guards are the physical cutover owned by the existing optional migrations.
// Reuse their exact guard bodies rather than inventing another history owner.
const userAnonymizeNativeMaterialHistoryReadySQL = `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass($1) AND c.conname=$3 AND c.contype='c' AND c.convalidated)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=pg_catalog.to_regclass($1) AND a.attname=$2 AND a.attnum>0 AND NOT a.attisdropped AND NOT a.attnotnull)
 AND (SELECT count(*)=5 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=pg_catalog.to_regclass($1) AND a.attnum>0 AND NOT a.attisdropped
  AND a.attname IN ('erased_cascade_id','erased_generation','erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'))
 AND ($4::text='' OR (
  EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
   WHERE p.oid=pg_catalog.to_regprocedure('identity_password.guard_'||$4||'()')
   AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql'
   AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc=$5)
  AND NOT EXISTS (SELECT 1 FROM (VALUES ('_guard',31),('_no_truncate',34)) required(suffix,kind)
   WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
    WHERE t.tgrelid=pg_catalog.to_regclass($1) AND t.tgname=$4||required.suffix
    AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_'||$4||'()')
    AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=required.kind
    AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::pg_catalog.int2vector
    AND t.tgparentid=0 AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred))
 ))`

const userAnonymizeNativeCredentialIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indrelid='identity_password.credentials'::pg_catalog.regclass
 AND c.relkind='i' AND a.amname='btree' AND i.indisvalid AND i.indisready AND i.indislive
 AND i.indisunique AND i.indisprimary AND NOT i.indisexclusion
 AND i.indnkeyatts=2 AND i.indnatts=2 AND i.indexprs IS NULL AND i.indpred IS NULL
 AND i.indoption::text='0 0'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='user_id'
)`

// Native writers commit these rows with their original commands. The exact
// live-row predicates match the installed partial indexes, so neither journal
// filtering nor disposed-history scans are needed. Replacements retain only
// structural versions/digests; prepared credential bytes belong to the kernel.
// Preserve native command order for the signed-record existence probes, as in
// session's anonymizedSessionResidueSQL. Plain EXISTS can prefer a whole-table
// scan when a dense historical subject has no remaining live payloads.
const userAnonymizeNativeMaterialResidueSQL = `SELECT
 EXISTS (SELECT 1 FROM identity_password.credentials
  WHERE tenant_id=$1 AND user_id=$2 AND encoded_hash IS NOT NULL)
 OR COALESCE((SELECT true FROM identity_password.signin_records
  WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL ORDER BY command_id LIMIT 1), false)
 OR COALESCE((SELECT true FROM identity_password.reauthentication_records
  WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL AND purpose='identity.password.verify'
  ORDER BY command_id LIMIT 1), false)
 OR COALESCE((SELECT true FROM identity_password.mfa_primary_records
  WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL ORDER BY command_id LIMIT 1), false)`
