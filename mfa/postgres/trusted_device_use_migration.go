package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TrustedDeviceUseMigrationSource widens only the original device issuance
// purpose CHECK. Allocate Version, Version+1 and Version+2 after installed issue
// and revocation histories. Expand retains the original check, validation scans
// separately, and cutover drops only that check under a bounded metadata lock.
// Install all stages before selecting reuse. Immutable device identities and
// explicit-revocation attribution remain unchanged. No backfill or destructive
// downgrade is supplied; reverting runtime code may retain the expanded schema.
type TrustedDeviceUseMigrationSource struct{ Version migrations.Version }

// Load returns three forward-only stages without IO or partially loaded history.
func (s TrustedDeviceUseMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	var result []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_mfa_trusted_device_use_expand", trustedDeviceUseExpandSQL},
		{"identity_mfa_trusted_device_use_validate", trustedDeviceUseValidateSQL},
		{"identity_mfa_trusted_device_use_cutover", trustedDeviceUseCutoverSQL},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

const trustedDeviceUseExpandSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_mfa.trusted_devices ADD CONSTRAINT mfa_trusted_device_issuing_purpose_v2
 CHECK(issuing_purpose IN('identity.mfa.totp-verify','identity.mfa.trusted-device-use')) NOT VALID;`

const trustedDeviceUseValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_mfa.trusted_devices VALIDATE CONSTRAINT mfa_trusted_device_issuing_purpose_v2;`

const trustedDeviceUseCutoverSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_mfa.trusted_devices DROP CONSTRAINT trusted_devices_issuing_purpose_check;`
