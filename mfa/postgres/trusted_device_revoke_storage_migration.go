package mfapostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TrustedDeviceRevokeStorageMigrationSource optionally appends revocation
// authority and original-command tombstones to the installed issuance history.
// Base must include the exact TrustedDeviceIssueMigrationSource migration.
// Allocate all four versions permanently after Base, in their declared order.
// Apply every stage before enabling a revocation owner; this source creates no
// revocation command, authentication path, factor or session invalidation.
//
// Expansion adds nullable attribution without backfilling existing active or
// revoked devices. NOT VALID constraints protect new writes immediately, with
// validation scanning separately from the bounded exclusive metadata lock.
// Each partial index builds concurrently in its own nontransactional stage.
// The caller's bounded runner owns migration locking and execution lifetimes.
// A failed concurrent build can leave an invalid index: inspect pg_index and
// explicitly drop that invalid index concurrently before retrying. Same-name
// objects are never adopted. Reverting runtime code can retain this additive
// schema; no destructive downgrade or alternate offline history is supplied.
type TrustedDeviceRevokeStorageMigrationSource struct {
	Base                                                                  migrations.Source
	Version, ValidationVersion, ActiveIndexVersion, TombstoneIndexVersion migrations.Version
}

var _ migrations.Source = TrustedDeviceRevokeStorageMigrationSource{}

// Load returns copied, forward-only history without IO. Missing, substituted,
// duplicated or unordered native issuance history and invalid versions deny
// without a partial result. Cancellation and Base errors are preserved.
func (s TrustedDeviceRevokeStorageMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "trusted_device_revoke_storage_migration"}
	if ctx == nil || s.Base == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ActiveIndexVersion <= s.ValidationVersion || s.TombstoneIndexVersion <= s.ActiveIndexVersion || s.TombstoneIndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	value := reflect.ValueOf(s.Base)
	switch value.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		if value.IsNil() {
			return nil, invalid
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var issuance bool
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		switch step.Name() {
		case "identity_mfa_trusted_device_issuance":
			if issuance || step.UpSQL() != trustedDeviceIssueSQL || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			issuance = true
		case "identity_mfa_trusted_device_revoke_storage_expand", "identity_mfa_trusted_device_revoke_storage_validate", "identity_mfa_trusted_device_revoke_storage_active_index", "identity_mfa_trusted_device_revoke_storage_tombstone_index":
			return nil, invalid
		}
	}
	if !issuance {
		return nil, invalid
	}
	result := append([]migrations.Migration(nil), history...)
	for _, stage := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.Version, "identity_mfa_trusted_device_revoke_storage_expand", migrations.TransactionModeDefault, trustedDeviceRevokeStorageExpansionSQL},
		{s.ValidationVersion, "identity_mfa_trusted_device_revoke_storage_validate", migrations.TransactionModeDefault, trustedDeviceRevokeStorageValidationSQL},
		{s.ActiveIndexVersion, "identity_mfa_trusted_device_revoke_storage_active_index", migrations.TransactionModeNone, trustedDeviceRevokeStorageActiveIndexSQL},
		{s.TombstoneIndexVersion, "identity_mfa_trusted_device_revoke_storage_tombstone_index", migrations.TransactionModeNone, trustedDeviceRevokeStorageTombstoneIndexSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, stage.mode, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// This independent per-account generation is advanced by the protected owner
// only when devices actually become terminal. It is not a factor generation,
// session epoch or second command journal. Existing generic terminal records
// deliberately retain absent attribution; only explicit revocation records
// bind the original native action and database time for historical recovery.
const trustedDeviceRevokeStorageExpansionSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity_mfa.trusted_device_revocation_authorities(
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 version identity.version NOT NULL,
 PRIMARY KEY(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id)
);
ALTER TABLE identity_mfa.trusted_devices
 ADD COLUMN revoked_command_id bytea,
 ADD COLUMN revoked_purpose text COLLATE "C",
 ADD COLUMN revoked_at timestamptz,
 ADD COLUMN revocation_authority_version identity.version,
 ADD CONSTRAINT mfa_trusted_device_revocation_attribution CHECK(
  num_nonnulls(revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)=0
  OR (num_nonnulls(revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)=4
      AND state='revoked'
      AND octet_length(revoked_command_id)=16
      AND revoked_command_id<>decode(repeat('00',16),'hex')
      AND revoked_purpose='identity.mfa.trusted-device-revoke'
      AND isfinite(revoked_at) AND revoked_at>=issued_at)
 ) NOT VALID,
 ADD CONSTRAINT mfa_trusted_device_revocation_command
 FOREIGN KEY(tenant_id,revoked_purpose,revoked_command_id)
 REFERENCES identity.commands(tenant_id,purpose,command_id) NOT VALID;

CREATE FUNCTION identity_mfa.trusted_device_identity_immutable_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF ROW(NEW.tenant_id,NEW.user_id,NEW.device_id,NEW.deployment,
        NEW.digest_version,NEW.digest,NEW.issued_at,NEW.expires_at,
        NEW.factor_id,NEW.enrollment_version,NEW.factor_authority_version,
        NEW.issuing_command_id,NEW.issuing_purpose,NEW.primary_command_id,
        NEW.continuation_id,NEW.continuation_scope_digest,NEW.continuation_version,
        NEW.session_schema,NEW.session_id,NEW.session_version,NEW.family_id,
        NEW.family_version,NEW.session_digest_version,NEW.session_digest,NEW.session_authority)
 IS DISTINCT FROM
    ROW(OLD.tenant_id,OLD.user_id,OLD.device_id,OLD.deployment,
        OLD.digest_version,OLD.digest,OLD.issued_at,OLD.expires_at,
        OLD.factor_id,OLD.enrollment_version,OLD.factor_authority_version,
        OLD.issuing_command_id,OLD.issuing_purpose,OLD.primary_command_id,
        OLD.continuation_id,OLD.continuation_scope_digest,OLD.continuation_version,
        OLD.session_schema,OLD.session_id,OLD.session_version,OLD.family_id,
        OLD.family_version,OLD.session_digest_version,OLD.session_digest,OLD.session_authority) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_identity',MESSAGE='trusted device issuance identity is immutable';
 END IF;
 IF OLD.state='revoked' AND ROW(NEW.state,NEW.version,NEW.revoked_command_id,NEW.revoked_purpose,NEW.revoked_at,NEW.revocation_authority_version)
 IS DISTINCT FROM ROW(OLD.state,OLD.version,OLD.revoked_command_id,OLD.revoked_purpose,OLD.revoked_at,OLD.revocation_authority_version) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_terminal',MESSAGE='trusted device terminal record is immutable';
 END IF;
 IF NEW.state IS DISTINCT FROM OLD.state AND NOT(OLD.state='active' AND NEW.state='revoked' AND NEW.version>OLD.version) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_transition',MESSAGE='trusted device revocation must advance its version';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.trusted_device_identity_immutable_v1() FROM PUBLIC;
CREATE TRIGGER mfa_trusted_device_identity_immutable BEFORE UPDATE ON identity_mfa.trusted_devices
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.trusted_device_identity_immutable_v1();
`

const trustedDeviceRevokeStorageValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.trusted_devices VALIDATE CONSTRAINT mfa_trusted_device_revocation_attribution;
ALTER TABLE identity_mfa.trusted_devices VALIDATE CONSTRAINT mfa_trusted_device_revocation_command;
`

const trustedDeviceRevokeStorageActiveIndexSQL = `CREATE INDEX CONCURRENTLY mfa_trusted_device_active_scope ON identity_mfa.trusted_devices(tenant_id,user_id,device_id) WHERE state='active';`

const trustedDeviceRevokeStorageTombstoneIndexSQL = `CREATE INDEX CONCURRENTLY mfa_trusted_device_revoked_command_scope ON identity_mfa.trusted_devices(tenant_id,user_id,revoked_command_id,device_id) WHERE state='revoked' AND revoked_command_id IS NOT NULL;`
