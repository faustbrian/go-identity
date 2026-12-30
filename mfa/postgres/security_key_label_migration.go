package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyLabelMigrationSource adds, after
// SecurityKeyDisableMigrationSource, the account holder's label to confirmed
// security keys and a label version that a rename advances. The row version
// stays 2: sessions completed with a key fence it, so a rename must not move
// it. Allocate Version and ValidationVersion permanently in that namespace
// and install both before selecting security-key rename.
//
// Version adds a label column with a constant empty default and a label
// version column with a constant default of 1, both catalog-only changes,
// and their bounds as CHECKs NOT VALID under a short lock timeout.
// ValidationVersion validates both, scanning without blocking writes. Code
// on the previous schema keeps working throughout: its inserts omit both
// columns and get the defaults. Readers may read them once the columns
// exist; rename waits for the validated CHECKs. No records are backfilled
// and no destructive downgrade is supplied.
type SecurityKeyLabelMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load preserves predecessor bytes and returns the expand and validate
// steps. A history without the disable cutover, unordered or conflicting
// versions, typed-nil Base and canceled contexts deny without partial
// history.
func (s SecurityKeyLabelMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilEnrollmentPrimary(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 || len(history) >= migrations.MaxMigrationFiles-1 {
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
	if !seen["identity_mfa_security_key_disable_cutover"] {
		return nil, invalidAuthority()
	}
	var out []migrations.Migration
	for _, step := range []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.Version, "identity_mfa_security_key_label", securityKeyLabelExpandSQL},
		{s.ValidationVersion, "identity_mfa_security_key_label_validate", securityKeyLabelValidateSQL},
	} {
		m, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			return nil, invalidAuthority()
		}
		out = append(out, m)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), out...), nil
}

// securityKeyLabelExpandSQL is catalog-only: two columns with constant
// defaults and their NOT VALID bounds, the label's as for TOTP and OTP
// labels.
const securityKeyLabelExpandSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factors
 ADD COLUMN label text NOT NULL DEFAULT '',
 ADD COLUMN label_version bigint NOT NULL DEFAULT 1,
 ADD CONSTRAINT security_key_factors_label
  CHECK(octet_length(label)<=128 AND label !~ '[[:cntrl:]]') NOT VALID,
 ADD CONSTRAINT security_key_factors_label_version
  CHECK(label_version>=1) NOT VALID;
`

// securityKeyLabelValidateSQL scans under SHARE UPDATE EXCLUSIVE, which
// blocks no reads or writes.
const securityKeyLabelValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factors VALIDATE CONSTRAINT security_key_factors_label;
ALTER TABLE identity_mfa.security_key_factors VALIDATE CONSTRAINT security_key_factors_label_version;
`
