package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyFactorUpdateMigrationSource adds, after
// SecurityKeyStepUpTargetMigrationSource, the effect history of a
// self-service security-key removal: one row per removing command, naming
// the removed factor, the consumed factor-management proof, the account
// factor generation and active-factor move, and the email recovery identity
// that a last-factor removal kept. Allocate Version permanently in that
// namespace and install it before selecting SecurityKeyFactorUpdateService.
//
// Version only creates the new table. Its CHECKs are inline because the
// table is created empty; its foreign keys take brief SHARE ROW EXCLUSIVE
// locks on the referenced tables, bounded by a short lock timeout. Existing
// tables and code are unchanged, no records are backfilled and no
// destructive downgrade is supplied.
type SecurityKeyFactorUpdateMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load preserves predecessor bytes and returns the expand step. A history
// without validated step-up target storage, unordered or conflicting
// versions, typed-nil Base and canceled contexts deny without partial
// history.
func (s SecurityKeyFactorUpdateMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if !seen["identity_mfa_security_key_factors"] || !seen["identity_mfa_security_key_step_up_targets_validate"] {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_factor_update_effects", migrations.TransactionModeDefault, securityKeyFactorUpdateEffectsSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// securityKeyFactorUpdateEffectsSQL is immutable removal history holding only
// opaque tenant, user, factor, proof and command IDs, versions, counts and the
// recovery configuration digest: no PII. Like the TOTP and OTP factor-update
// effect rows it has no anonymization erasure; its parents are never deleted.
// It keeps the removed factor's reference
// (the factor row itself is erased) and the consumed proof. A removal moves
// the account generation by one and the active-factor count down by one;
// exactly a last-factor removal records the email recovery identity it kept.
const securityKeyFactorUpdateEffectsSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE identity_mfa.security_key_factor_update_effects (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.mfa.factor-update'),
 factor_id text COLLATE "C" NOT NULL CHECK(factor_id ~ '^[A-Za-z0-9_-]{22}$'),
 before_authority identity.version NOT NULL CHECK(before_authority<18446744073709551615),
 after_authority identity.version NOT NULL CHECK(after_authority=before_authority+1),
 active_before smallint NOT NULL CHECK(active_before BETWEEN 1 AND 64),
 active_after smallint NOT NULL CHECK(active_after=active_before-1),
 proof_id text COLLATE "C" NOT NULL REFERENCES identity_mfa.security_key_factor_verifications(proof_id),
 recovery_identity bytea CHECK(octet_length(recovery_identity)=32 AND recovery_identity<>'\x0000000000000000000000000000000000000000000000000000000000000000'::bytea),
 PRIMARY KEY(tenant_id,command_id),
 UNIQUE(tenant_id,factor_id),
 UNIQUE(proof_id),
 FOREIGN KEY(tenant_id,user_id,factor_id) REFERENCES identity_mfa.factor_references(tenant_id,user_id,factor_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK((active_after=0)=(recovery_identity IS NOT NULL))
);
`
