package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhonePasswordResetRequestPreparationProvenanceMigrationSource expands native
// request-key preparation with its authenticated original recipient. Install
// after RequestKeyPreparationMigrationSource and native status/privacy admission
// schema, before selecting RequestKeyConfig's phone provenance writer. The two
// phases commit separately: bounded metadata-lock expansion, then validation
// under PostgreSQL's validation lock with an operator-owned finite budget.
// Existing rows remain NULL/unknown; this neither backfills nor fences legacy
// writers. Only a new mapping carrying a known subject locks that root user,
// before any mapping row effects, against destructive admission. Both optional
// old and new binaries remain usable. Code rollback retains additive schema and
// provenance; no destructive down, observer, retirement or clearance is supplied.
type PhonePasswordResetRequestPreparationProvenanceMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies forward-only expansion and validation without database access.
// The existing migration runner owns allocation, atomicity and retry.
func (s PhonePasswordResetRequestPreparationProvenanceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_phone_reset_request_preparation_provenance", migrations.TransactionModeDefault, phoneResetRequestPreparationProvenanceSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_phone_reset_request_preparation_provenance_validate", migrations.TransactionModeDefault, phoneResetRequestPreparationProvenanceValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

var phoneResetRequestPreparationProvenanceSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.request_key_mappings
 ADD COLUMN phone_reset_request_preparation_subject_id identity.directory_id,
 ADD CONSTRAINT identity_phone_reset_request_preparation_provenance_shape CHECK (
 phone_reset_request_preparation_subject_id IS NULL OR (
  method='POST' AND route_id='identity.phone.password-reset-request'
  AND request_preparation_identity IS NOT NULL
  AND request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex'))) NOT VALID;
CREATE FUNCTION identity.guard_phone_reset_request_preparation_subject() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.phone_reset_request_preparation_subject_id IS DISTINCT FROM OLD.phone_reset_request_preparation_subject_id THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_request_preparation_subject_immutable',
    MESSAGE='immutable phone request preparation subject';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.phone_reset_request_preparation_subject_id IS NOT NULL THEN
  PERFORM 1 FROM identity.users u
   WHERE u.tenant_id=NEW.tenant_id AND u.user_id=NEW.phone_reset_request_preparation_subject_id
    AND u.status='active' AND u.privacy_disposition='idle' FOR SHARE OF u;
  IF NOT FOUND THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_request_preparation_subject_admission',
    MESSAGE='phone request preparation requires active identity';
  END IF;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER request_key_mapping_phone_reset_preparation_subject
 BEFORE INSERT OR UPDATE ON identity.request_key_mappings
 FOR EACH ROW EXECUTE FUNCTION identity.guard_phone_reset_request_preparation_subject();`

const phoneResetRequestPreparationProvenanceValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.request_key_mappings VALIDATE CONSTRAINT identity_phone_reset_request_preparation_provenance_shape;`
