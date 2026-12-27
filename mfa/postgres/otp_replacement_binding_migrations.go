package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OTPReplacementBindingGuardMigrationSource makes an OTP factor's
// replacement binding immutable: once a row is inserted, its
// replaces_factor_id, replaces_version and created_purpose never change. The anonymization
// worker routes a pending OTP confirmation by that binding, so it must not
// move under a recovery. Install after OTPReplacementMigrationSource's
// expansion and validation steps, with one permanently allocated version.
// The step only adds a trigger, under a five-second lock bound; it rewrites
// no row and needs no backfill. No supported path updates these columns;
// deletion stays allowed. They hold only opaque factor IDs, versions and the
// creating purpose, so they are kept, never nulled: an anonymization or
// erasure step must not add an UPDATE of them, which this trigger refuses.
// This source selects no operation.
type OTPReplacementBindingGuardMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one forward-only step without IO and rejects a history without
// the validated replacement binding.
func (s OTPReplacementBindingGuardMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalidAuthority()
	}
	for _, old := range history {
		if old.Version() >= s.Version {
			return nil, invalidAuthority()
		}
	}
	var expanded, validated bool
	for _, old := range history {
		switch {
		case old.Name() == "identity_mfa_otp_replacement_expand" && old.UpSQL() == otpReplacementExpansionSQL:
			expanded = true
		case old.Name() == "identity_mfa_otp_replacement_validate" && old.UpSQL() == otpReplacementValidationSQL:
			validated = expanded
		}
	}
	if !validated {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_otp_replacement_binding_guard", migrations.TransactionModeDefault, otpReplacementBindingGuardSQL, "")
	if err != nil {
		return nil, err
	}
	return append(history, step), nil
}

const otpReplacementBindingGuardSQL = `SET LOCAL lock_timeout = '5s';
CREATE FUNCTION identity_mfa.guard_otp_replacement_binding() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF ROW(NEW.replaces_factor_id,NEW.replaces_version,NEW.created_purpose) IS DISTINCT FROM ROW(OLD.replaces_factor_id,OLD.replaces_version,OLD.created_purpose) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP replacement binding is immutable';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER otp_replacement_binding_immutable BEFORE UPDATE OF replaces_factor_id,replaces_version,created_purpose ON identity_mfa.otp_factors
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.guard_otp_replacement_binding();`
