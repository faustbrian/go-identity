package mfapostgres

import (
	"context"
	identity "github.com/faustbrian/go-identity"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyActivationRequestMigrationSource appends the retained verify
// request digest to confirmed security-key factors, after native MFA history
// that already contains SecurityKeyFactorMigrationSource. Allocate Version
// permanently in that namespace and apply it before deploying the
// client-command verify owner, which writes the digest in the activation
// Work and compares it on a committed same-command retry. Rows confirmed
// before this step keep a NULL digest; a retry of such a command is refused.
type SecurityKeyActivationRequestMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load preserves predecessor bytes and returns one forward-only ALTER step.
// A history without confirmed security-key storage, an unordered version,
// typed-nil Base and canceled contexts deny without partial history.
func (s SecurityKeyActivationRequestMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	step, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_activation_request", migrations.TransactionModeDefault, securityKeyActivationRequestSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

const securityKeyActivationRequestSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factors ADD COLUMN activation_request_digest bytea CHECK(activation_request_digest IS NULL OR octet_length(activation_request_digest)=32);`
