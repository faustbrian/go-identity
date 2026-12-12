package mfapostgres

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeRecoveryCodeErasureMigrationSource appends optional terminal
// digest absence to installed native recovery history. Install it separately
// before selecting the account-anonymization eraser. Existing migration bytes,
// code rows, digests and native non-null writer shapes remain unchanged.
// Allocate Version permanently after the selected MFA history; no down exists.
type UserAnonymizeRecoveryCodeErasureMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns the unchanged prefix and one forward-only metadata migration.
// The migration takes short metadata locks with a bounded wait, scans/backfills
// no rows and erases nothing. Keep it installed when reverting runtime code.
func (s UserAnonymizeRecoveryCodeErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_recovery_code_erasure", migrations.TransactionModeDefault, userAnonymizeRecoveryCodeErasureSQL, "")
	if err != nil {
		return nil, err
	}
	history[len(history)-1] = step
	return history, nil
}

// The predecessor's NOT NULL guarantees no pre-existing absent digests. Native
// writers lock factor authority, factor/set, then code rows (recovery_lock.go).
// Parent SHARE locking below serializes erasure with parent state changes;
// the parent guard prevents a later transition from reviving erased custody.
const userAnonymizeRecoveryCodeErasureSQL = `SET LOCAL lock_timeout='5s';
DO $precondition$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_mfa.recovery_codes'::regclass AND attname='digest'
  AND attnum>0 AND NOT attisdropped AND attnotnull AND atttypid='bytea'::regtype) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_recovery_erasure_predecessor',MESSAGE='native non-null recovery history required';
 END IF;
END
$precondition$;
ALTER TABLE identity_mfa.recovery_codes ALTER COLUMN digest DROP NOT NULL;
CREATE FUNCTION identity_mfa.recovery_code_erasure_guard_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
 parent_state smallint;
 expected_count smallint;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.digest IS NULL THEN
   IF NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_recovery_code_erasure_guard',MESSAGE='erased recovery history is immutable';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF NEW.digest IS NOT NULL THEN
  RETURN NEW;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_recovery_code_erasure_guard',MESSAGE='absent recovery digest requires existing history';
 END IF;
 IF ROW(NEW.tenant_id,NEW.set_id,NEW.code_index,NEW.consumed_command_id,NEW.consumed_purpose,NEW.consumed_at) IS DISTINCT FROM
    ROW(OLD.tenant_id,OLD.set_id,OLD.code_index,OLD.consumed_command_id,OLD.consumed_purpose,OLD.consumed_at) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_recovery_code_erasure_guard',MESSAGE='recovery erasure must retain original history';
 END IF;
 SELECT state,code_count INTO parent_state,expected_count FROM identity_mfa.recovery_sets
  WHERE tenant_id=NEW.tenant_id AND set_id=NEW.set_id FOR SHARE;
 IF NOT FOUND OR parent_state<>3 OR NEW.code_index>=expected_count THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_recovery_code_erasure_guard',MESSAGE='recovery digest absence requires retired parent';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.recovery_code_erasure_guard_v1() FROM PUBLIC;
CREATE TRIGGER mfa_recovery_code_erasure_guard BEFORE INSERT OR UPDATE ON identity_mfa.recovery_codes
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.recovery_code_erasure_guard_v1();
CREATE FUNCTION identity_mfa.recovery_set_erasure_guard_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF NEW.state<>3 AND EXISTS(SELECT 1 FROM identity_mfa.recovery_codes
  WHERE tenant_id=OLD.tenant_id AND set_id=OLD.set_id AND digest IS NULL) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_recovery_set_erasure_guard',MESSAGE='erased recovery set cannot reactivate';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.recovery_set_erasure_guard_v1() FROM PUBLIC;
CREATE TRIGGER mfa_recovery_set_erasure_guard BEFORE UPDATE OF state ON identity_mfa.recovery_sets
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.recovery_set_erasure_guard_v1();`
