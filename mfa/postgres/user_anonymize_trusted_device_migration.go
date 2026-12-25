package mfapostgres

import (
	"context"
	"math"
	"reflect"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeTrustedDeviceMigrationSource appends optional native credential
// disposal to exact installed issuance history. WithRevocationHistory must
// explicitly match whether Base includes all four exact revocation-storage
// stages; issuance-only consumers need no revocation authority installation.
// Allocate Version, ValidationVersion and IndexVersion permanently after Base.
// Load owns no IO and may be called independently and concurrently.
//
// Install metadata expansion, separate bounded validation and the concurrent
// partial index before enabling the eraser. The caller's runner owns migration
// locking and finite deadlines. Interrupted indexes must be inspected and an
// invalid index removed explicitly before retry; same-name indexes are never
// adopted. Expansion neither backfills nor rewrites the populated table.
// Native pending-anonymization cascade/consumer history must be installed before
// disposal; the database guard independently locks its current exact admission.
// Keep this schema on runtime rollback: disposed payload cannot be recovered.
type UserAnonymizeTrustedDeviceMigrationSource struct {
	Base                                     migrations.Source
	Version, ValidationVersion, IndexVersion migrations.Version
	WithRevocationHistory                    bool
}

// Load preserves every predecessor's source/checksum and returns forward-only
// stages, rejecting missing, substituted, duplicated or mismatched history.
func (s UserAnonymizeTrustedDeviceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_trusted_device_migration"}
	if ctx == nil || s.Base == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.IndexVersion <= s.ValidationVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	v := reflect.ValueOf(s.Base)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		if v.IsNil() {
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
	predecessors := []struct {
		name string
		sql  string
		mode migrations.TransactionMode
	}{
		{"identity_mfa_trusted_device_issuance", trustedDeviceIssueSQL, migrations.TransactionModeDefault},
		{"identity_mfa_trusted_device_revoke_storage_expand", trustedDeviceRevokeStorageExpansionSQL, migrations.TransactionModeDefault},
		{"identity_mfa_trusted_device_revoke_storage_validate", trustedDeviceRevokeStorageValidationSQL, migrations.TransactionModeDefault},
		{"identity_mfa_trusted_device_revoke_storage_active_index", trustedDeviceRevokeStorageActiveIndexSQL, migrations.TransactionModeNone},
		{"identity_mfa_trusted_device_revoke_storage_tombstone_index", trustedDeviceRevokeStorageTombstoneIndexSQL, migrations.TransactionModeNone},
	}
	var previous migrations.Version
	matched := 0
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || strings.HasPrefix(step.Name(), "identity_mfa_trusted_device_erasure_") {
			return nil, invalid
		}
		previous = step.Version()
		for i, predecessor := range predecessors {
			if step.Name() != predecessor.name {
				continue
			}
			if i != matched || step.UpSQL() != predecessor.sql || step.DownSQL() != "" || step.TransactionMode() != predecessor.mode {
				return nil, invalid
			}
			matched++
		}
	}
	want := 1
	if s.WithRevocationHistory {
		want = len(predecessors)
	}
	if matched != want {
		return nil, invalid
	}
	expansion := strings.ReplaceAll(userAnonymizeTrustedDeviceExpansionSQL, "@revocation@", "false")
	if s.WithRevocationHistory {
		expansion = strings.ReplaceAll(userAnonymizeTrustedDeviceExpansionSQL, "@revocation@", "true") + userAnonymizeTrustedDeviceRevocationGuardSQL
	}
	result := append([]migrations.Migration(nil), history...)
	for _, stage := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.Version, "identity_mfa_trusted_device_erasure_expand", migrations.TransactionModeDefault, expansion},
		{s.ValidationVersion, "identity_mfa_trusted_device_erasure_validate", migrations.TransactionModeDefault, userAnonymizeTrustedDeviceValidationSQL},
		{s.IndexVersion, "identity_mfa_trusted_device_erasure_index", migrations.TransactionModeNone, userAnonymizeTrustedDeviceIndexSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, stage.mode, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// Use unconstrained nullable numeric plus NOT VALID validation rather than
// adding a constrained domain column that may scan/rewrite populated storage.
const userAnonymizeTrustedDeviceExpansionSQL = `SET LOCAL lock_timeout='5s';
DO $precondition$
BEGIN
 IF (SELECT count(*) FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_mfa.trusted_devices'::regclass AND attnum>0 AND NOT attisdropped AND attnotnull
  AND ((attname IN('digest','continuation_scope_digest','session_digest') AND atttypid='bytea'::regtype)
   OR (attname='session_authority' AND atttypid='jsonb'::regtype)))<>4
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='identity_mfa.trusted_devices'::regclass
  AND tgname='mfa_trusted_device_identity_immutable' AND NOT tgisinternal) IS DISTINCT FROM @revocation@ THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_predecessor',MESSAGE='exact selected native trusted device history required';
 END IF;
END;
$precondition$;
ALTER TABLE identity_mfa.trusted_devices
 ALTER COLUMN digest DROP NOT NULL,
 ALTER COLUMN continuation_scope_digest DROP NOT NULL,
 ALTER COLUMN session_digest DROP NOT NULL,
 ALTER COLUMN session_authority DROP NOT NULL,
 ADD COLUMN payload_erased_cascade_id text COLLATE "C",
 ADD COLUMN payload_erased_generation numeric,
 ADD CONSTRAINT mfa_trusted_device_payload_shape CHECK(
  (num_nonnulls(digest,continuation_scope_digest,session_digest,session_authority)=4
   AND num_nonnulls(payload_erased_cascade_id,payload_erased_generation)=0)
  OR (num_nonnulls(digest,continuation_scope_digest,session_digest,session_authority)=0
   AND state='revoked' AND payload_erased_cascade_id IS NOT NULL
   AND payload_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND payload_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND payload_erased_generation IS NOT NULL AND payload_erased_generation BETWEEN 1 AND 18446744073709551615
   AND scale(payload_erased_generation)=0)) NOT VALID;
CREATE FUNCTION identity_mfa.trusted_device_payload_erasure_guard_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='retained trusted device history cannot be truncated';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.payload_erased_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='disposed trusted device history cannot be removed';
  END IF;
  RETURN OLD;
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.payload_erased_generation IS NOT NULL THEN
   IF NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='disposed trusted device history is immutable';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF NEW.payload_erased_generation IS NULL THEN
  IF NEW.payload_erased_cascade_id IS NOT NULL OR num_nonnulls(NEW.digest,NEW.continuation_scope_digest,NEW.session_digest,NEW.session_authority)<>4 THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='live trusted device must retain complete original custody';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='disposal requires retained original custody';
 END IF;
 IF num_nonnulls(NEW.digest,NEW.continuation_scope_digest,NEW.session_digest,NEW.session_authority)<>0
 OR NEW.state<>'revoked' OR NEW.version IS DISTINCT FROM (CASE WHEN OLD.state='active' THEN OLD.version+1 ELSE OLD.version END)
 OR (to_jsonb(NEW)-ARRAY['digest','continuation_scope_digest','session_digest','session_authority','state','version','payload_erased_cascade_id','payload_erased_generation'])
 IS DISTINCT FROM
 (to_jsonb(OLD)-ARRAY['digest','continuation_scope_digest','session_digest','session_authority','state','version','payload_erased_cascade_id','payload_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='disposal must retain exact original trusted device history';
 END IF;
 PERFORM 1 FROM identity.user_anonymize_cascades a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(j.tenant_id,j.purpose,j.command_id)
 JOIN identity.commands original ON (original.tenant_id,original.purpose,original.command_id)=(OLD.tenant_id,OLD.issuing_purpose,OLD.issuing_command_id)
 JOIN identity.identity_command_id_claims original_claim ON (original_claim.tenant_id,original_claim.purpose,original_claim.command_id)=(original.tenant_id,original.purpose,original.command_id)
 WHERE a.tenant_id=OLD.tenant_id AND a.user_id=OLD.user_id
 AND a.cascade_id=NEW.payload_erased_cascade_id AND a.generation=NEW.payload_erased_generation AND a.state='pending'
 AND a.manifest_version='identity-lifecycle-consumers-v1' AND m.consumer_id='identity/mfa'
 AND j.state='committed' AND j.terminal_class='committed' AND NOT k.retired
 AND original.state='committed' AND original.terminal_class='committed' AND NOT original_claim.retired
 AND OLD.issuing_purpose IN('identity.mfa.totp-verify','identity.mfa.trusted-device-use')
 AND u.privacy_disposition='anonymization-pending' AND u.status IN('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version
 AND a.privacy_epoch>=2 AND u.privacy_epoch>=a.privacy_epoch
 AND NOT u.legal_hold AND u.legal_hold_version>=a.legal_hold_version
 AND a.legal_hold=(mod(u.legal_hold_version-a.legal_hold_version,2)=1)
 AND u.privacy_epoch-a.privacy_epoch=div(u.legal_hold_version-a.legal_hold_version,2)
 FOR SHARE OF a,m,u,j,k,original,original_claim;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_trusted_device_erasure_guard',MESSAGE='disposal requires current native admission';
 END IF;
 RETURN NEW;
END;
$body$;
REVOKE ALL ON FUNCTION identity_mfa.trusted_device_payload_erasure_guard_v1() FROM PUBLIC;
CREATE TRIGGER mfa_trusted_device_erasure_guard BEFORE INSERT OR UPDATE OR DELETE ON identity_mfa.trusted_devices
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.trusted_device_payload_erasure_guard_v1();
CREATE TRIGGER mfa_trusted_device_erasure_no_truncate BEFORE TRUNCATE ON identity_mfa.trusted_devices
 FOR EACH STATEMENT EXECUTE FUNCTION identity_mfa.trusted_device_payload_erasure_guard_v1();
`

// Keep the installed ordinary immutable function byte-for-byte unchanged. Only
// marker-bearing writes take the new stricter guard instead; its complete-row
// comparison preserves every optional revocation attribute and prior version.
const userAnonymizeTrustedDeviceRevocationGuardSQL = `DROP TRIGGER mfa_trusted_device_identity_immutable ON identity_mfa.trusted_devices;
CREATE TRIGGER mfa_trusted_device_identity_immutable BEFORE UPDATE ON identity_mfa.trusted_devices
 FOR EACH ROW WHEN (NEW.payload_erased_generation IS NULL)
 EXECUTE FUNCTION identity_mfa.trusted_device_identity_immutable_v1();`

const userAnonymizeTrustedDeviceValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.trusted_devices VALIDATE CONSTRAINT mfa_trusted_device_payload_shape;`

const userAnonymizeTrustedDeviceIndexSQL = `CREATE INDEX CONCURRENTLY mfa_trusted_device_payload_by_user
 ON identity_mfa.trusted_devices(tenant_id,user_id,device_id) WHERE payload_erased_generation IS NULL`
