package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) emailOTPResetMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state == nil || s.state.features == nil || s.state.features.emailOTPReset == nil {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_email_otp_reset_migrations"}
	phase := s.state.features.emailOTPReset.config.MigrationPhase
	if ctx == nil || len(catalog) == 0 || phase != EmailOTPResetExpand && phase != EmailOTPResetValidate {
		return nil, invalid
	}
	var base []migrations.Migration
	var factors []migrations.Migration
	var otpFactors bool
	for _, h := range catalog {
		switch h.namespace {
		case "identity_reset_kernel":
			base = h.history
		case "identity_mfa":
			factors = h.history
		case "identity_mfa_otp":
			otpFactors = true
		}
	}
	if len(base) == 0 || len(factors) == 0 {
		return nil, invalid
	}
	// Native reset checks real pending TOTP and OTP storage even for a genuine
	// known-empty account. Reuse existing storage history without selecting any
	// enrollment, login or factor mutation service.
	var err error
	if len(factors) < 6 {
		catalog, err = mfaEnrollmentMigrationCatalog(ctx, catalog, s.state.config.Schema)
		if err != nil {
			return nil, err
		}
	}
	if !otpFactors {
		// Installs OTP factor storage: keep StoreConfiguration.installsOTPFactorStorage in step.
		history, err := mfaOTPFactorHistory(ctx, catalog, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	const receiptVersion migrations.Version = 1903
	all, err := (kernel.EmailOTPPasswordResetMigrationSource{Base: fixedMigrationSource(base), Version: receiptVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	receipt := all[len(base):]
	material, err := (passwordpg.EmailOTPPasswordResetMigrationSource{Version: 31}).Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := s.state.features.migrations.resetSchema
	sessions, err := (sessionpg.EmailOTPPasswordResetMigrationSource{Schema: schema, Version: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		namespace          string
		owner              ModuleID
		steps              []migrations.Migration
		schema, constraint string
	}{
		{"identity_email_otp_reset_kernel", "identity/postgres", receipt, "identity", "credential_replacements.credential_replacements_operation_check"},
		{"identity_email_otp_reset_password", "identity/password/postgres", material, "identity_password", "replacements.replacements_purpose_check"},
		{"identity_email_otp_reset_session", "identity/session/postgres", sessions, schema, "password_resets.password_resets_purpose_check"},
	} {
		if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == item.namespace }) {
			return nil, invalid
		}
		steps := item.steps
		var boundary migrations.Version
		if phase == EmailOTPResetExpand {
			steps = steps[:1]
		} else {
			boundary = steps[1].Version()
		}
		h := migrationHistory{namespace: item.namespace, history: steps, owners: map[migrations.Version]ModuleID{}, activationBoundary: boundary}
		for _, step := range steps {
			h.owners[step.Version()] = item.owner
		}
		// Validation introduces no new object. Its original expansion guard
		// must not misclassify the installed CHECK as a pending-step collision.
		h.guards = []migrationGuard{{version: steps[0].Version(), schema: item.schema, constraints: []string{item.constraint}, constraintValue: "identity.otp.password-reset"}}
		catalog = append(catalog, h)
	}
	return catalog, nil
}

func (s StoreSet) requireEmailOTPResetMigrations(ctx context.Context) error {
	modules := []ModuleID{"identity/postgres", "identity/password/postgres", "identity/session/postgres", "identity/mfa/postgres", "identity/otp/postgres", "capability/postgres/identity", "identity/delivery/postgres"}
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
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	var selected []migrationHistory
	for _, h := range catalog {
		if h.namespace == "identity_email_otp_reset_kernel" || h.namespace == "identity_email_otp_reset_password" || h.namespace == "identity_email_otp_reset_session" {
			selected = append(selected, h)
		}
	}
	if len(selected) != 3 {
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
