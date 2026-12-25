package mfapostgres

import (
	"context"
	identity "github.com/faustbrian/go-identity"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyEnrollmentMigrationSource appends pending security-key storage
// after native MFA history that includes FactorReferenceMigrationSource; each
// pending row registers its factor reference. Consumers installing it must pass
// FactorProfiles{SecurityKeys: true} (plus OTP when installed) to every MFA
// owner so pending security keys share the budget and fence email-OTP reset.
// Allocate Version permanently in that namespace. It stores no cryptographic
// key or counter, no confirmed factor and initializes no missing account
// authority. The WebAuthn owner retains protocol state; confirmation and
// session completion require their own selected owners.
type SecurityKeyEnrollmentMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load preserves predecessor bytes and returns one forward-only CREATE step.
// Zero, typed-nil, absent authority, unordered/conflicting versions and canceled
// contexts deny without a partial history. No IO or destructive rollback runs.
func (s SecurityKeyEnrollmentMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	// Pending security keys register in the shared factor-reference namespace
	// so every owner sees their identity and method.
	if !seen["identity_mfa_factor_references"] {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_enrollments", migrations.TransactionModeDefault, securityKeyEnrollmentSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// Pending intent and confirmed credential mapping are deliberately different
// shapes. No nullable protocol secret or fake active-factor row is installed.
// The authority row is locked before these rows by the protected writer.
const securityKeyEnrollmentSQL = `CREATE TABLE identity_mfa.security_key_enrollments (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 factor_id text COLLATE "C" NOT NULL CHECK(factor_id ~ '^[A-Za-z0-9_-]{22}$'),
 row_version identity.version NOT NULL CHECK(row_version=1),
 authority_version identity.version NOT NULL,
 rp_id text COLLATE "C" NOT NULL CHECK(octet_length(rp_id) BETWEEN 1 AND 253),
 origin text COLLATE "C" NOT NULL CHECK(octet_length(origin) BETWEEN 1 AND 2048),
 rp_version identity.version NOT NULL,
 user_handle bytea NOT NULL CHECK(octet_length(user_handle)=32),
 created_command_id bytea NOT NULL CHECK(octet_length(created_command_id)=16),
 created_purpose text COLLATE "C" NOT NULL CHECK(created_purpose='identity.mfa.security-key-register-options'),
 created_at timestamptz NOT NULL CHECK(isfinite(created_at) AND created_at>='0001-01-01 00:00:00+00'::timestamptz),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at) AND expires_at<'10000-01-01 00:00:00+00'::timestamptz AND expires_at>=created_at+interval '1 second' AND expires_at<=created_at+interval '15 minutes'),
 PRIMARY KEY(tenant_id,factor_id),
 UNIQUE(tenant_id,created_purpose,created_command_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity_mfa.factor_authorities(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id,factor_id) REFERENCES identity_mfa.factor_references(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,created_purpose,created_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE TRIGGER mfa_security_key_factor_reference BEFORE INSERT OR UPDATE OF tenant_id,user_id,factor_id ON identity_mfa.security_key_enrollments
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.register_factor_reference_v1('security-key');
CREATE INDEX mfa_security_key_pending_account ON identity_mfa.security_key_enrollments(tenant_id,user_id,expires_at);
`
