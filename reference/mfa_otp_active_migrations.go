package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) otpActiveMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state == nil || s.state.features == nil || s.state.features.mfaOTPEnrollment == nil || s.state.features.mfaOTPEnrollment.active == nil {
		return catalog, nil
	}
	for i, h := range catalog {
		if h.namespace != "identity_mfa_otp" {
			continue
		}
		steps, err := (mfapg.OTPFactorVerificationMigrationSource{Base: fixedMigrationSource(h.history), Version: 17}).Load(ctx)
		if err != nil {
			return nil, err
		}
		owners := make(map[migrations.Version]ModuleID, len(h.owners)+1)
		for v, owner := range h.owners {
			owners[v] = owner
		}
		owners[17] = "identity/mfa/postgres"
		catalog[i] = migrationHistory{namespace: h.namespace, history: steps, owners: owners, guards: append(append([]migrationGuard(nil), h.guards...), migrationGuard{version: 17, schema: "identity_mfa", tables: []string{"otp_factor_verifications"}})}
		otp := s.state.features.mfaOTPEnrollment
		// Organization owner action proofs extend the recovery-regeneration
		// CHECK, so they select its schema predecessors without selecting
		// any of those services.
		organizationSelected := otp.organizationActions
		if otp.manage != nil || otp.disable != nil || otp.regenerate != nil || organizationSelected {
			steps, err = (mfapg.OTPFactorManagementMigrationSource{Base: fixedMigrationSource(steps), Version: 18}).Load(ctx)
			if err != nil {
				return nil, err
			}
			owners[18] = "identity/mfa/postgres"
			catalog[i].history = steps
			catalog[i].guards = append(catalog[i].guards, migrationGuard{version: 18, schema: "identity_mfa", tables: []string{"otp_factor_update_effects"}, columns: []string{"otp_factors.label"}})
			replacementSelected := otp.replacement != nil
			if otp.disable != nil || replacementSelected || otp.regenerate != nil || organizationSelected || otp.manage.RemovalConfigured() {
				steps, err = (mfapg.OTPFactorRemovalMigrationSource{Base: fixedMigrationSource(steps), Version: 19}).Load(ctx)
				if err != nil {
					return nil, err
				}
				owners[19] = "identity/mfa/postgres"
				catalog[i].history = steps
				catalog[i].guards = append(catalog[i].guards, migrationGuard{version: 19, schema: "identity_mfa", columns: []string{"otp_factor_update_effects.action", "otp_factor_update_effects.recovery_identity"}})
			}
			// Keep the full existing prefix before replacement so a later
			// disable selection cannot insert an older step into its ledger.
			if otp.disable != nil || replacementSelected || otp.regenerate != nil || organizationSelected {
				steps, err = (mfapg.OTPDisableMigrationSource{Base: fixedMigrationSource(steps), Version: 20}).Load(ctx)
				if err != nil {
					return nil, err
				}
				owners[20] = "identity/mfa/postgres"
				catalog[i].history = steps
				catalog[i].guards = append(catalog[i].guards, migrationGuard{version: 20, schema: "identity_mfa", columns: []string{"otp_factor_update_effects.disable_target"}})
			}
			if replacementSelected {
				catalog, err = appendMFAOTPReplacementFactorHistory(ctx, catalog, i)
				if err != nil {
					return nil, err
				}
			}
			if otp.regenerate != nil || organizationSelected {
				catalog, err = appendMFAOTPRegenerationHistory(ctx, catalog, i)
				if err != nil {
					return nil, err
				}
			}
			if organizationSelected {
				catalog, err = appendMFAOTPOrganizationActionHistory(ctx, catalog, i)
				if err != nil {
					return nil, err
				}
			}
			// Reuse the existing session disposition history when TOTP management
			// already selected it. OTP does not create another session-effect owner.
			for j, existing := range catalog {
				if existing.namespace == "identity_mfa_recovery_dispositions" {
					if existing.owners[2] == "" {
						extension, e := (sessionpg.MFAFactorUpdateSessionMigrationSource{Schema: s.state.features.migrations.passwordSigninSchema, Version: 2}).Load(ctx)
						if e != nil {
							return nil, e
						}
						catalog[j].history = append(append(existing.history[:0:0], existing.history...), extension...)
						catalog[j].owners = make(map[migrations.Version]ModuleID, len(existing.owners)+1)
						for v, owner := range existing.owners {
							catalog[j].owners[v] = owner
						}
						catalog[j].owners[2] = "identity/session/postgres"
					}
					return s.appendOTPActiveSessionHistory(ctx, catalog, j, s.state.features.migrations.passwordSigninSchema, otp)
				}
			}
			schema := s.state.features.migrations.passwordSigninSchema
			dispositions, e := (sessionpg.MFARecoverySessionMigrationSource{Schema: schema, Version: 1}).Load(ctx)
			if e != nil {
				return nil, e
			}
			extension, e := (sessionpg.MFAFactorUpdateSessionMigrationSource{Schema: schema, Version: 2}).Load(ctx)
			if e != nil {
				return nil, e
			}
			catalog = append(catalog, migrationHistory{namespace: "identity_mfa_recovery_dispositions", history: append(dispositions, extension...), owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"}, guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"mfa_recovery_dispositions"}}}})
			return s.appendOTPActiveSessionHistory(ctx, catalog, len(catalog)-1, schema, otp)
		}
		return catalog, nil
	}
	return nil, identity.InvalidInputError{Field: "reference_mfa_otp_active_history"}
}

func (s StoreSet) appendOTPActiveSessionHistory(ctx context.Context, catalog []migrationHistory, index int, schema string, otp *mfaOTPEnrollmentState) ([]migrationHistory, error) {
	var records []migrations.Record
	if otp.replacement != nil && catalog[index].owners[3] == "" {
		var err error
		records, err = s.mfaOTPDispositionRecords(ctx)
		if err != nil {
			return nil, err
		}
	}
	return appendOTPActiveSessionHistory(ctx, catalog, index, schema, otp, records)
}

func appendOTPActiveSessionHistory(ctx context.Context, catalog []migrationHistory, index int, schema string, otp *mfaOTPEnrollmentState, records []migrations.Record) ([]migrationHistory, error) {
	if otp.replacement == nil {
		return appendOTPDisableSessionHistory(ctx, catalog, index, schema, otp.disable != nil)
	}
	catalog, err := retainMFAOTPDisableHistory(ctx, catalog, index, schema, records)
	if err != nil {
		return nil, err
	}
	h := &catalog[index]
	if h.owners[4] == "" {
		steps, err := (sessionpg.MFATOTPReplacementSessionMigrationSource{Schema: schema, Version: 4}).Load(ctx)
		if err != nil {
			return nil, err
		}
		// Retain the published TOTP-compatible purpose prefix even if the
		// caller enables only OTP replacement today.
		h.history = append(h.history, steps...)
		h.owners[4] = "identity/session/postgres"
	}
	steps, err := (sessionpg.MFAOTPReplacementSessionMigrationSource{Schema: schema, Version: 5, ValidationVersion: 6}).Load(ctx)
	if err != nil {
		return nil, err
	}
	h.history = append(h.history, steps...)
	h.owners[5], h.owners[6] = "identity/session/postgres", "identity/session/postgres"
	h.guards = append(h.guards, migrationGuard{version: 6, schema: schema, constraints: []string{"mfa_recovery_dispositions.mfa_recovery_dispositions_purpose_check"}, constraintValue: "identity.mfa.otp-verify"})
	return appendOTPDisableSessionHistory(ctx, catalog, index, schema, otp.disable != nil)
}

func appendOTPDisableSessionHistory(ctx context.Context, catalog []migrationHistory, index int, schema string, selected bool) ([]migrationHistory, error) {
	// Replacement v4 independently includes disable. It may follow [1,2]
	// without optional v3; inserting v3 afterward both reorders installed
	// history and would narrow v4's confirmation-purpose constraint.
	if !selected || catalog[index].owners[3] != "" || catalog[index].owners[4] == "identity/session/postgres" {
		return catalog, nil
	}
	steps, err := (sessionpg.MFADisableSessionMigrationSource{Schema: schema, Version: 3}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog[index].history = append(catalog[index].history[:len(catalog[index].history):len(catalog[index].history)], steps...)
	owners := make(map[migrations.Version]ModuleID, len(catalog[index].owners)+1)
	for version, owner := range catalog[index].owners {
		owners[version] = owner
	}
	owners[3] = "identity/session/postgres"
	catalog[index].owners = owners
	return catalog, nil
}
