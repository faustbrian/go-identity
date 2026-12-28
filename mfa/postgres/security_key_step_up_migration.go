package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyStepUpMigrationSource appends security-key step-up proof
// storage after native MFA history that already contains
// SecurityKeyFactorMigrationSource. Allocate Version permanently in that
// namespace. Install it before selecting SecurityKeyActiveStepUpService or
// NewOrganizationActionSecurityKeyFactorSource.
//
// A proof row is the one-use schema 4 record a security-key step-up issued
// for one organization owner action on one organization. It names its
// factor without a foreign key, so factor erasure (admin reset, user
// anonymization) is never blocked by an issued proof; consumption fences
// the current factor itself. The step creates a new empty table, so its
// constraints validate against no rows and it takes no lock on existing
// storage. No records are backfilled and no destructive downgrade is
// supplied.
type SecurityKeyStepUpMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load preserves predecessor bytes and returns one forward-only CREATE step.
// A history without confirmed security-key storage, an unordered or
// conflicting version, typed-nil Base and canceled contexts deny without
// partial history.
func (s SecurityKeyStepUpMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilEnrollmentPrimary(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 || len(history) >= migrations.MaxMigrationFiles {
		return nil, invalidAuthority()
	}
	canonical, err := (MigrationSource{Version: history[0].Version()}).Load(ctx)
	if err != nil || history[0] != canonical[0] {
		return nil, invalidAuthority()
	}
	var previous migrations.Version
	seen := make(map[string]bool, len(history))
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || seen[step.Name()] {
			return nil, invalidAuthority()
		}
		previous, seen[step.Name()] = step.Version(), true
	}
	if !seen["identity_mfa_security_key_factors"] {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_step_up_proofs", migrations.TransactionModeDefault, securityKeyStepUpProofSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// The proof ID is the issuing verify command; purpose is that command's
// operation, and used_* records the one organization owner action command
// that consumed it, all three set together. User anonymization erases the
// signed record: NULL is terminal material absence, and the guard keeps the
// rest of the row as immutable original history, as for OTP proofs.
const securityKeyStepUpProofSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE identity_mfa.security_key_factor_verifications (
 proof_id text COLLATE "C" PRIMARY KEY CHECK(proof_id ~ '^[A-Za-z0-9_-]{22}$'),
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL CHECK(factor_id ~ '^[A-Za-z0-9_-]{22}$'),
 enrollment_version identity.version NOT NULL,
 factor_authority_version identity.version NOT NULL,
 organization_id text COLLATE "C" NOT NULL CHECK(organization_id ~ '^[!-~]{1,128}$'),
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.mfa.security-key-step-up-verify'),
 record bytea CHECK(octet_length(record) BETWEEN 1 AND 32768),
 used_command_id bytea CHECK(octet_length(used_command_id)=16),
 used_purpose text COLLATE "C" CHECK(used_purpose IN('identity.organization.archive','identity.organization.restore','identity.organization.delete','identity.organization.owner-transfer')),
 used_at timestamptz CHECK(isfinite(used_at)),
 UNIQUE(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,used_purpose,used_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(proof_id=translate(rtrim(encode(command_id,'base64'),'='),'+/','-_')),
 CHECK(num_nonnulls(used_command_id,used_purpose,used_at) IN(0,3))
);
CREATE INDEX mfa_security_key_factor_verification_subject ON identity_mfa.security_key_factor_verifications(tenant_id,user_id,proof_id);
CREATE FUNCTION identity_mfa.security_key_verification_erasure_guard_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_security_key_verification_erasure_guard',MESSAGE='retained verification history cannot be truncated';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.record IS NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_security_key_verification_erasure_guard',MESSAGE='disposed verification history cannot be removed';
  END IF;
  RETURN OLD;
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.record IS NULL THEN
   IF NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_security_key_verification_erasure_guard',MESSAGE='disposed verification history is immutable';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF NEW.record IS NOT NULL THEN
  RETURN NEW;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_security_key_verification_erasure_guard',MESSAGE='absent verification material requires original history';
 END IF;
 IF (to_jsonb(NEW)-'record') IS DISTINCT FROM (to_jsonb(OLD)-'record') THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_security_key_verification_erasure_guard',MESSAGE='verification disposal must retain original history';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.security_key_verification_erasure_guard_v1() FROM PUBLIC;
CREATE TRIGGER mfa_security_key_verification_erasure_guard BEFORE INSERT OR UPDATE OR DELETE ON identity_mfa.security_key_factor_verifications
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.security_key_verification_erasure_guard_v1();
CREATE TRIGGER mfa_security_key_verification_erasure_no_truncate BEFORE TRUNCATE ON identity_mfa.security_key_factor_verifications
 FOR EACH STATEMENT EXECUTE FUNCTION identity_mfa.security_key_verification_erasure_guard_v1();
`
