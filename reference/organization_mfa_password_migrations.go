package reference

import (
	"context"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const organizationMFAPasswordNamespace = "identity_organization_mfa_password_session"

// organizationMFAFactorNamespace extends the organization MFA record pair to
// password/OTP and password/security-key sessions; it follows the password
// namespace directly.
const organizationMFAFactorNamespace = "identity_organization_mfa_factor_session"

// organizationMFAPasswordMigrationCatalog admits password/TOTP, password/OTP
// and password/security-key session records with a selected organization when a password MFA graph selects active
// organizations. It extends whichever session record check the catalog
// installed last, so it runs after every other record-check suffix.
func (s StoreSet) organizationMFAPasswordMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || !f.migrations.organizationMFAPassword {
		return catalog, nil
	}
	schema := f.migrations.passwordSigninSchema
	previous := ""
	for _, h := range catalog {
		for _, guard := range h.guards {
			if guard.schema != schema {
				continue
			}
			for _, name := range guard.constraints {
				if strings.HasPrefix(name, "sessions.session_record_binding_") {
					previous = strings.TrimPrefix(name, "sessions.")
				}
			}
		}
	}
	if schema == "" || previous == "" {
		return nil, identity.InvalidInputError{Field: "reference_organization_mfa_password_migrations"}
	}
	records, err := (sessionpg.OrganizationMFAPasswordRecordMigrationSource{Schema: schema, PreviousConstraint: previous, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := make(map[migrations.Version]ModuleID, len(records))
	for _, step := range records {
		owners[step.Version()] = "identity/session/postgres"
	}
	catalog = append(catalog, migrationHistory{namespace: organizationMFAPasswordNamespace, history: records, owners: owners, guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_organization_mfa_password_v1", "sessions.session_credential_continuation_organization_mfa_password_v1"}}}})
	// OTP and security-key password/MFA sessions select organizations too:
	// their record branch extends the organization pair right after it.
	factors, err := (sessionpg.OrganizationMFAPasswordFactorRecordMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	factorOwners := make(map[migrations.Version]ModuleID, len(factors))
	for _, step := range factors {
		factorOwners[step.Version()] = "identity/session/postgres"
	}
	return append(catalog, migrationHistory{namespace: organizationMFAFactorNamespace, history: factors, owners: factorOwners, guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_organization_mfa_factor_v1", "sessions.session_credential_continuation_organization_mfa_factor_v1"}}}}), nil
}

// The organization MFA suffixes are installed last and replace the preceding
// session-record and continuation CHECKs of their schema; the factor pair
// replaces the password pair. Readiness then requires the installed factor
// successors instead of the dropped names.
func organizationMFAPasswordReadinessGuards(state *storeState, guards []migrationGuard) []migrationGuard {
	f := state.features
	if f == nil || !f.migrations.organizationMFAPassword {
		return guards
	}
	schema := f.migrations.passwordSigninSchema
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			switch {
			case strings.HasPrefix(name, "sessions.session_record_binding_"):
				guards[i].constraints[j] = "sessions.session_record_binding_organization_mfa_factor_v1"
			case strings.HasPrefix(name, "sessions.session_credential_continuation_"):
				guards[i].constraints[j] = "sessions.session_credential_continuation_organization_mfa_factor_v1"
			}
		}
	}
	return guards
}
