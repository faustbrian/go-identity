package mfapostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyFactorMigrationSource appends confirmed security-key factor
// storage after native MFA history that already contains
// SecurityKeyEnrollmentMigrationSource. Allocate Version permanently in that
// namespace. A confirmed factor references its exact pending enrollment and
// registers its factor reference; the WebAuthn owner keeps the public key and
// counter. Consumers installing it keep FactorProfiles{SecurityKeys: true}.
type SecurityKeyFactorMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load preserves predecessor bytes and returns one forward-only CREATE step.
// A history without pending security-key storage, an unordered or conflicting
// version, typed-nil Base and canceled contexts deny without partial history.
func (s SecurityKeyFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilEnrollmentPrimary(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 || len(history) >= migrations.MaxMigrationFiles {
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
	if !seen["identity_mfa_security_key_enrollments"] {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_factors", migrations.TransactionModeDefault, securityKeyFactorSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// The empty table needs only brief locks: its foreign keys validate against
// no rows. The pending table gains the composite unique key the confirmed row
// references; that index builds under SHARE lock on the small pending table.
const securityKeyFactorSQL = `ALTER TABLE identity_mfa.security_key_enrollments ADD CONSTRAINT mfa_security_key_enrollment_subject UNIQUE(tenant_id,user_id,factor_id);
CREATE TABLE identity_mfa.security_key_factors (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL CHECK(factor_id ~ '^[A-Za-z0-9_-]{22}$'),
 row_version identity.version NOT NULL CHECK(row_version=2),
 credential_id bytea NOT NULL CHECK(octet_length(credential_id) BETWEEN 1 AND 1023),
 authority_before identity.version NOT NULL,
 activation_command_id bytea NOT NULL CHECK(octet_length(activation_command_id)=16),
 activation_purpose text COLLATE "C" NOT NULL CHECK(activation_purpose='identity.mfa.security-key-register-verify'),
 confirmed_at timestamptz NOT NULL CHECK(isfinite(confirmed_at)),
 PRIMARY KEY(tenant_id,factor_id),
 UNIQUE(tenant_id,credential_id),
 UNIQUE(tenant_id,activation_purpose,activation_command_id),
 FOREIGN KEY(tenant_id,user_id,factor_id) REFERENCES identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,user_id,factor_id) REFERENCES identity_mfa.factor_references(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,activation_purpose,activation_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE TRIGGER mfa_security_key_confirmed_factor_reference BEFORE INSERT OR UPDATE OF tenant_id,user_id,factor_id ON identity_mfa.security_key_factors
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.register_factor_reference_v1('security-key');
`
