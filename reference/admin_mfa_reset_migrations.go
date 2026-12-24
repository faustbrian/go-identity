package reference

import (
	"context"
	"maps"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	adminMFAResetKernelHistory    = "identity_admin_mfa_reset_kernel"
	adminMFAResetApprovalHistory  = "identity_mfa_admin_reset_approval"
	adminMFAResetTOTPLabelHistory = "identity_mfa_admin_reset_totp_label"
)

func (s StoreSet) requireAdminMFAResetMigrations(ctx context.Context) error {
	if s.state.features == nil || s.state.features.adminMFAReset == nil {
		return nil
	}
	modules := []ModuleID{"identity/postgres", "identity/mfa/postgres", "identity/session/postgres", "audit/postgres", "outbox/postgres/identity"}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	return nil
}

// Run after the actual phone, MFA and device catalogs. Reset inspects all native
// factor kinds even in a TOTP-only deployment; storage does not select their
// issue, verification, management or HTTP services. Retention keeps the exact
// installed histories visible after runtime reset is switched off.
func (s StoreSet) adminMFAResetMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.adminMFAReset == nil && !s.state.features.retainAdminMFAResetHistory {
		return catalog, nil
	}
	if ctx == nil || len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_admin_mfa_reset_migrations"}
	}
	catalog = slices.Clone(catalog)
	var err error
	catalog, err = adminMFAResetFactorStorageCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_password_totp_trusted_device" }) {
		catalog, err = passwordTOTPTrustedDeviceMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_kernel" }) {
		expiry, err := s.organizationRequestKeyExpiryHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, expiry)
	}
	catalog, err = nativeCascadeStorageCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	approval, err := (mfapg.AdminMFAResetApprovalMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: adminMFAResetApprovalHistory, history: approval,
		owners: map[migrations.Version]ModuleID{1: "identity/mfa/postgres"},
		guards: []migrationGuard{{version: 1, schema: "identity_mfa", tables: []string{"admin_reset_approvals"}}},
	}), nil
}

func adminMFAResetFactorStorageCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	invalid := identity.InvalidInputError{Field: "reference_admin_mfa_reset_factor_history"}
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_mfa" })
	if index < 0 {
		return nil, invalid
	}
	h := catalog[index]
	h.history, h.owners, h.guards = slices.Clone(h.history), maps.Clone(h.owners), slices.Clone(h.guards)
	if !slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Name() == "identity_mfa_factor_verifications" }) {
		steps, err := (mfapg.FactorVerificationMigrationSource{Base: fixedMigrationSource(h.history), Version: 8}).Load(ctx)
		if err != nil {
			return nil, err
		}
		h.history, h.owners[8] = steps, "identity/mfa/postgres"
		h.guards = append(h.guards, migrationGuard{version: 8, schema: "identity_mfa", tables: []string{"factor_verifications"}})
	}
	if !slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Name() == "identity_mfa_factor_management" }) {
		if !slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Version() >= 9 }) {
			steps, err := (mfapg.FactorManagementMigrationSource{Base: fixedMigrationSource(h.history), Version: 9}).Load(ctx)
			if err != nil {
				return nil, err
			}
			h.history, h.owners[9] = steps, "identity/mfa/postgres"
			h.guards = append(h.guards, migrationGuard{version: 9, schema: "identity_mfa", tables: []string{"factor_update_effects"}, columns: []string{"totp_factors.label"}})
		} else {
			// Email-change/device-revoke proof storage can legitimately exist
			// without management v9. Inserting that older step would rewrite
			// history; reallocating its SQL would narrow the existing proof
			// CHECK. Reset needs only the label column, not management effects.
			// Retain the actual MFA prefix and append the native online label
			// projection in its own permanent physical ledger.
			steps, err := (mfapg.AdminMFAResetTOTPLabelMigrationSource{Base: fixedMigrationSource(h.history), Version: 40, ValidationVersion: 41}).Load(ctx)
			if err != nil {
				return nil, err
			}
			projection := migrationHistory{
				namespace: adminMFAResetTOTPLabelHistory,
				history:   steps[len(h.history):],
				owners:    map[migrations.Version]ModuleID{40: "identity/mfa/postgres", 41: "identity/mfa/postgres"},
				guards:    []migrationGuard{{version: 40, schema: "identity_mfa", columns: []string{"totp_factors.label"}, constraints: []string{"totp_factors.totp_factors_label_check"}}},
			}
			// Deliberately leave preflight empty: Reference must commit each
			// native stage separately so validation cannot inherit expansion's
			// ACCESS EXCLUSIVE lock. Both stages remain required for readiness.
			labelIndex := slices.IndexFunc(catalog, func(item migrationHistory) bool { return item.namespace == adminMFAResetTOTPLabelHistory })
			if labelIndex < 0 {
				catalog = append(catalog, projection)
			} else {
				installed := catalog[labelIndex]
				if !slices.Equal(installed.history, projection.history) || !maps.Equal(installed.owners, projection.owners) || installed.preflight != "" || installed.nativeOnly {
					return nil, invalid
				}
			}
		}
	}
	catalog[index] = h
	otpIndex := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_mfa_otp" })
	if otpIndex < 0 {
		// Factor references occupy their existing independent ledger; construct
		// against enrollment's immutable prefix, not its later active-proof steps
		// whose version numbers overlap this distinct physical ledger.
		if len(h.history) < 6 {
			return nil, invalid
		}
		prefix := migrationHistory{namespace: "identity_mfa", history: h.history[:6]}
		// Keep the full native OTP storage prefix through v16 before reset's
		// active-proof/management stages v17/v18. Reserving its send column does
		// not enable OTP login, but allows a later login selection to reuse the
		// exact installed ledger rather than insert an earlier version.
		// Installs OTP factor storage: keep StoreConfiguration.installsOTPFactorStorage in step.
		otp, err := mfaOTPFactorHistory(ctx, []migrationHistory{prefix}, true)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, otp)
		otpIndex = len(catalog) - 1
	}
	h = catalog[otpIndex]
	h.history, h.owners, h.guards = slices.Clone(h.history), maps.Clone(h.owners), slices.Clone(h.guards)
	if !slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Name() == "identity_mfa_otp_login_send" }) {
		// A historical active-proof prefix lacking v16 cannot be silently
		// rewritten. Only the still-contiguous enrollment prefix can append it.
		if slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Version() >= 16 }) {
			return nil, invalid
		}
		steps, err := (mfapg.OTPLoginSendMigrationSource{Version: 16}).Load(ctx)
		if err != nil {
			return nil, err
		}
		h.history = append(h.history, steps...)
		h.owners[16] = "identity/mfa/postgres"
		h.guards = append(h.guards, migrationGuard{version: 16, schema: "identity_mfa", columns: []string{"continuations.otp_send_command_id"}})
	}
	if !slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Name() == "identity_mfa_otp_factor_verifications" }) {
		steps, err := (mfapg.OTPFactorVerificationMigrationSource{Base: fixedMigrationSource(h.history), Version: 17}).Load(ctx)
		if err != nil {
			return nil, err
		}
		h.history, h.owners[17] = steps, "identity/mfa/postgres"
		h.guards = append(h.guards, migrationGuard{version: 17, schema: "identity_mfa", tables: []string{"otp_factor_verifications"}})
	}
	if !slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Name() == "identity_mfa_otp_factor_management" }) {
		steps, err := (mfapg.OTPFactorManagementMigrationSource{Base: fixedMigrationSource(h.history), Version: 18}).Load(ctx)
		if err != nil {
			return nil, err
		}
		h.history, h.owners[18] = steps, "identity/mfa/postgres"
		h.guards = append(h.guards, migrationGuard{version: 18, schema: "identity_mfa", tables: []string{"otp_factor_update_effects"}, columns: []string{"otp_factors.label"}})
	}
	catalog[otpIndex] = h
	return catalog, nil
}

// nativeCascadeStorageCatalog selects the complete native status cascade
// storage prefix once: identifier removal, phone removal 1900, phone change
// 1901 and factor reset 5400/5401. These native sources only widen
// stored-row checks; they select no phone or factor owner. The administrative
// MFA reset and the password compromise cascade both select it, so its bytes
// are identical whichever is enabled first.
func nativeCascadeStorageCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	catalog, err := emailRemovalMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	// Select the complete native cascade storage prefix once, independently of
	// phone runtime selection. Otherwise native reset v5400 would have different
	// bytes when phone removal/replacement is later enabled or disabled. These
	// native sources only widen stored-row CHECKs; they create no phone owner,
	// credential, proof, acknowledgement or HTTP operation.
	base := slices.Clone(catalog[0].history)
	for _, h := range catalog {
		switch h.namespace {
		case "identity_identifier_removal", "identity_phone_removal_kernel", "identity_phone_change_kernel":
			base = append(base, h.history...)
		}
	}
	slices.SortFunc(base, func(a, b migrations.Migration) int {
		if a.Version() < b.Version() {
			return -1
		}
		if a.Version() > b.Version() {
			return 1
		}
		return 0
	})
	if !slices.ContainsFunc(base, func(step migrations.Migration) bool { return step.Name() == "identity_phone_removal_cascade" }) {
		steps, err := (kernel.PhoneRemovalCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 1900}).Load(ctx)
		if err != nil {
			return nil, err
		}
		step := steps[len(steps)-1]
		catalog = append(catalog, migrationHistory{namespace: "identity_phone_removal_kernel", history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{1900: "identity/postgres"}, guards: []migrationGuard{{version: 1900, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "identity.phone.remove"}}})
		base = steps
	}
	if !slices.ContainsFunc(base, func(step migrations.Migration) bool { return step.Name() == "identity_phone_change_cascade" }) {
		steps, err := (kernel.PhoneChangeCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 1901}).Load(ctx)
		if err != nil {
			return nil, err
		}
		step := steps[len(steps)-1]
		catalog = append(catalog, migrationHistory{namespace: "identity_phone_change_kernel", history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{1901: "identity/postgres"}, guards: []migrationGuard{{version: 1901, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "identity.phone.update"}}})
		base = steps
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == adminMFAResetKernelHistory }) {
		return catalog, nil
	}
	history, err := (kernel.FactorResetCascadeMigrationSource{Base: fixedMigrationSource(base), Version: 5400, ValidationVersion: 5401}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{
		namespace: adminMFAResetKernelHistory, history: history[len(base):],
		owners: map[migrations.Version]ModuleID{5400: "identity/postgres", 5401: "identity/postgres"},
		guards: []migrationGuard{{version: 5400, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "lifecycle.cascade.factor_reset"}},
	})
	return catalog, nil
}
