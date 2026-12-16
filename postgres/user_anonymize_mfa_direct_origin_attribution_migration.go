package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFADirectOriginAttributionMigrationSource supplies optional
// forward subject attribution on the existing preparation journal. Allocate
// three unoccupied versions after counter preparation; install and validate
// before enabling the preparation writer or subject-history reader. The native
// writer supplies an authenticated Binding.UserID or the fully validated frozen
// MFACompletion.UserID, never a current-account lookup. No legacy attribution,
// erasure, retirement or execution authority is inferred by this schema.
//
// The concurrent index has no IF NOT EXISTS: interrupted builds require the
// migration runner's explicit recovery after inspecting the exact index and
// valid/ready/live state. Retain all three forward phases on caller rollback.
type UserAnonymizeMFADirectOriginAttributionMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
	IndexVersion      migrations.Version
}

var _ migrations.Source = UserAnonymizeMFADirectOriginAttributionMigrationSource{}

// Load supplies independent expansion, validation and online-index phases,
// without database I/O or changing prior migration bytes. The runner owns the
// validation and concurrent-build budgets; neither enrolls historical NULLs.
func (s UserAnonymizeMFADirectOriginAttributionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.IndexVersion <= s.ValidationVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_direct_origin_attribution_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_direct_origin_attribution", migrations.TransactionModeDefault, mfaDirectOriginAttributionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_direct_origin_attribution_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_mfa_direct_origin_attribution_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_mfa_direct_origin_subject_index", migrations.TransactionModeNone, mfaDirectOriginAttributionIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate, index}, nil
}

// Base text avoids scanning a populated journal when adding a constrained
// domain. The separate NOT VALID check has the existing directory_id shape.
const mfaDirectOriginAttributionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE identity.commands
 ADD COLUMN mfa_direct_origin_subject_id text COLLATE "C",
 ADD CONSTRAINT identity_mfa_direct_origin_attribution_shape CHECK (
  mfa_direct_origin_subject_id IS NULL OR (
   octet_length(mfa_direct_origin_subject_id) BETWEEN 1 AND 128
   AND mfa_direct_origin_subject_id !~ '[[:cntrl:] ]'
   AND preparation_profile IS NOT NULL AND preparation_profile IN (1,2,3,4)
   AND purpose IN ('identity.mfa.enable','identity.mfa.totp-uri','identity.mfa.totp-verify',
    'identity.mfa.otp-send','identity.mfa.otp-verify','identity.mfa.factor-update',
    'identity.mfa.recovery-regenerate','identity.mfa.trusted-device-revoke'))) NOT VALID;

CREATE FUNCTION identity.guard_mfa_direct_origin_attribution() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.mfa_direct_origin_subject_id IS NOT NULL THEN
   IF NEW.mfa_direct_origin_subject_id IS DISTINCT FROM OLD.mfa_direct_origin_subject_id
    OR ROW(NEW.tenant_id,NEW.purpose,NEW.command_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.purpose,OLD.command_id) THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_direct_origin_attribution_guard',MESSAGE='MFA original subject attribution is immutable';
   END IF;
   RETURN NEW;
  END IF;
  IF NEW.mfa_direct_origin_subject_id IS NULL THEN
   RETURN NEW;
  END IF;
  IF OLD.preparation_declaration IS NOT NULL OR OLD.preparation_started_generation IS NOT NULL
   OR OLD.preparation_ciphertext IS NOT NULL OR OLD.preparation_ciphertext_generation IS NOT NULL OR OLD.command_plan IS NOT NULL
   OR ROW(NEW.tenant_id,NEW.purpose,NEW.command_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.purpose,OLD.command_id) THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_direct_origin_attribution_guard',MESSAGE='MFA original subject attribution cannot enroll historical preparation';
  END IF;
 END IF;
 IF NEW.mfa_direct_origin_subject_id IS NOT NULL AND (NEW.state='pending' AND NEW.command_plan IS NULL
  AND (NEW.preparation_declaration IS NOT NULL OR NEW.preparation_started_generation IS NOT NULL)) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_direct_origin_attribution_guard',MESSAGE='MFA original subject attribution requires initial preparation';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER identity_mfa_direct_origin_attribution_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW EXECUTE FUNCTION identity.guard_mfa_direct_origin_attribution();
CREATE TRIGGER identity_mfa_direct_origin_attribution_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW EXECUTE FUNCTION identity.guard_mfa_direct_origin_attribution();`

// No state, ciphertext or retirement predicate may hide a declaration-only or
// aborted original from the subject's bounded history. Existing guards retain
// ownership of lifecycle/disposition; attribution is not a retirement marker.
const mfaDirectOriginAttributionIndexSQL = `CREATE INDEX CONCURRENTLY commands_mfa_direct_origin_subject
 ON identity.commands(tenant_id,mfa_direct_origin_subject_id,command_id)
 WHERE mfa_direct_origin_subject_id IS NOT NULL;`
