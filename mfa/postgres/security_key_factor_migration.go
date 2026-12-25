package mfapostgres

import (
	"context"
	identity "github.com/faustbrian/go-identity"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyFactorMigrationSource appends confirmed security-key factor
// storage after native MFA history that already contains
// SecurityKeyEnrollmentMigrationSource. Allocate Version permanently in that
// namespace. A confirmed factor references its exact pending enrollment and
// registers its factor reference; the WebAuthn owner keeps the public key and
// counter. Consumers installing it keep FactorProfiles{SecurityKeys: true}.
//
// IndexVersion builds the pending table's subject unique index concurrently in
// its own non-transactional step; Version then attaches it as a constraint and
// creates the confirmed-factor table. Apply both before deploying code that
// selects FactorProfiles.SecurityKeys, because the selected budget, reset and
// disable statements read security_key_factors.
type SecurityKeyFactorMigrationSource struct {
	Base         migrations.Source
	IndexVersion migrations.Version
	Version      migrations.Version
}

// Load preserves predecessor bytes and returns one forward-only CREATE step.
// A history without pending security-key storage, an unordered or conflicting
// version, typed-nil Base and canceled contexts deny without partial history.
func (s SecurityKeyFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilEnrollmentPrimary(s.Base) || s.IndexVersion == 0 || s.Version <= s.IndexVersion || s.Version > migrations.Version(math.MaxInt64) {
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
		if step.Version() <= previous || step.Version() >= s.IndexVersion || seen[step.Name()] {
			return nil, invalidAuthority()
		}
		previous, seen[step.Name()] = step.Version(), true
	}
	if !seen["identity_mfa_security_key_enrollments"] {
		return nil, invalidAuthority()
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_mfa_security_key_enrollment_subject", migrations.TransactionModeNone, securityKeyEnrollmentSubjectIndexSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_factors", migrations.TransactionModeDefault, securityKeyFactorSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), index, step), nil
}

// Pending rows are never purged, so the composite unique index the confirmed
// rows reference is built CONCURRENTLY outside a transaction, without blocking
// writers. If the build is interrupted it leaves an INVALID index: drop it and
// rerun the step. If the index already exists and is VALID (the build finished
// but the runner did not record the step), do not rerun it: record the step as
// applied and continue with the attach step.
const securityKeyEnrollmentSubjectIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY mfa_security_key_enrollment_subject ON identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id);
`

// Attaching the already valid index takes only a brief lock, bounded by
// lock_timeout so a long-running reader cannot stall writers behind it; the
// empty table's foreign keys validate against no rows.
const securityKeyFactorSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_enrollments ADD CONSTRAINT mfa_security_key_enrollment_subject UNIQUE USING INDEX mfa_security_key_enrollment_subject;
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
