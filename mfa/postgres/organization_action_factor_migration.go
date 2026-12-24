package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OrganizationActionFactorMigrationSource optionally admits exact native TOTP
// proof use for the organization owner actions (archive, restore, delete and
// owner transfer). Base must contain the selected native factor-verification
// history through TrustedDeviceRevokeFactorMigrationSource's cutover. Version,
// ValidationVersion and CutoverVersion follow that history in the same
// permanent namespace. Install all three steps before selecting an
// organization action factor consumer.
//
// Expansion retains the installed CHECK and adds its wider replacement NOT
// VALID under a bounded metadata lock; validation scans without that exclusive
// lock; cutover removes only the old CHECK and preserves its name. Every
// previous purpose, command foreign key, original evidence and atomic use
// marker stays unchanged. No records are backfilled and no destructive
// downgrade is supplied; reverting runtime code can retain this schema.
type OrganizationActionFactorMigrationSource struct {
	Base                                       migrations.Source
	Version, ValidationVersion, CutoverVersion migrations.Version
}

// Load is pure, forward-only and preserves the exact installed prefix. Invalid
// source, context or version ordering returns no partial history.
func (s OrganizationActionFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.CutoverVersion <= s.ValidationVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "identity_mfa_organization_action_factor_expand", migrations.TransactionModeDefault, organizationActionFactorExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_organization_action_factor_validate", migrations.TransactionModeDefault, organizationActionFactorValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	cutover, err := migrations.NewMigration(s.CutoverVersion, "identity_mfa_organization_action_factor_cutover", migrations.TransactionModeDefault, organizationActionFactorCutoverSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = expansion
	return append(history, validation, cutover), nil
}

// The trusted-device cutover's CHECK is the latest existing proof-purpose
// CHECK; retaining it through validation prevents premature use of the new
// purposes.
const organizationActionFactorExpansionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.factor_verifications
 ADD CONSTRAINT factor_verifications_organization_action_purpose_v1
 CHECK(used_purpose IN('identity.mfa.recovery-regenerate','identity.mfa.factor-update','identity.mfa.disable','identity.email.change-request','identity.mfa.trusted-device-revoke','identity.organization.archive','identity.organization.restore','identity.organization.delete','identity.organization.owner-transfer')) NOT VALID;
`

const organizationActionFactorValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.factor_verifications VALIDATE CONSTRAINT factor_verifications_organization_action_purpose_v1;
`

const organizationActionFactorCutoverSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.factor_verifications DROP CONSTRAINT factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.factor_verifications RENAME CONSTRAINT factor_verifications_organization_action_purpose_v1 TO factor_verifications_used_purpose_check;
`
