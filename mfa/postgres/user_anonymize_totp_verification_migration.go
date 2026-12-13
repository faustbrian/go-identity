package mfapostgres

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeTOTPVerificationErasureMigrationSource appends irreversible
// signed-material absence to native TOTP verification history. Install this
// metadata-only expansion before upgrading readers, then drain old recovery
// workers before selecting erasure. It changes no existing migration bytes,
// scans or backfills no rows, and leaves original non-null writers compatible.
// Keep the schema installed on code rollback; erased material cannot return.
type UserAnonymizeTOTPVerificationErasureMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one forward-only migration with a bounded metadata lock wait.
func (s UserAnonymizeTOTPVerificationErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_totp_verification_erasure", migrations.TransactionModeDefault, userAnonymizeTOTPVerificationErasureSQL, "")
	if err != nil {
		return nil, err
	}
	history[len(history)-1] = step
	return history, nil
}

// NULL is terminal material absence, not an alternate original. The guard
// preserves the complete native issuance/use tuple, so existing foreign keys
// and recovery joins retain their original authority after disposal.
const userAnonymizeTOTPVerificationErasureSQL = `SET LOCAL lock_timeout='5s';
DO $precondition$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_mfa.factor_verifications'::regclass AND attname='record'
  AND attnum>0 AND NOT attisdropped AND attnotnull AND atttypid='bytea'::regtype) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_totp_verification_erasure_predecessor',MESSAGE='native non-null verification history required';
 END IF;
END
$precondition$;
ALTER TABLE identity_mfa.factor_verifications ALTER COLUMN record DROP NOT NULL;
CREATE FUNCTION identity_mfa.totp_verification_erasure_guard_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_totp_verification_erasure_guard',MESSAGE='retained verification history cannot be truncated';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.record IS NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_totp_verification_erasure_guard',MESSAGE='disposed verification history cannot be removed';
  END IF;
  RETURN OLD;
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.record IS NULL THEN
   IF NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_totp_verification_erasure_guard',MESSAGE='disposed verification history is immutable';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF NEW.record IS NOT NULL THEN
  RETURN NEW;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_totp_verification_erasure_guard',MESSAGE='absent verification material requires original history';
 END IF;
 IF (to_jsonb(NEW)-'record') IS DISTINCT FROM (to_jsonb(OLD)-'record') THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_totp_verification_erasure_guard',MESSAGE='verification disposal must retain original history';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.totp_verification_erasure_guard_v1() FROM PUBLIC;
CREATE TRIGGER mfa_totp_verification_erasure_guard BEFORE INSERT OR UPDATE OR DELETE ON identity_mfa.factor_verifications
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.totp_verification_erasure_guard_v1();
CREATE TRIGGER mfa_totp_verification_erasure_no_truncate BEFORE TRUNCATE ON identity_mfa.factor_verifications
 FOR EACH STATEMENT EXECUTE FUNCTION identity_mfa.totp_verification_erasure_guard_v1();`
