package reference

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// MFAOTPRecoveryRegeneration returns explicitly selected native email-OTP
// whole-set replacement with original action-proof consumption and session
// revocation. Retained handles obey graph startup, tenant and shutdown guards.
// Historical recovery is code-free. It selects no HTTP route or fallback.
func (f FeatureSet) MFAOTPRecoveryRegeneration() (mfa.RecoveryRegenerationService, error) {
	if err := f.mfaOTPEnrollmentSelected(); err != nil {
		return nil, err
	}
	if f.state.features.mfaOTPEnrollment.regenerate == nil {
		return nil, identity.UnavailableError{}
	}
	return composedMFAOTPRegeneration(f), nil
}

type composedMFAOTPRegeneration struct{ state *storeState }

func (f composedMFAOTPRegeneration) RecoveryRegenerate(ctx context.Context, r mfa.RecoveryRegenerateRequest) (mfa.RecoveryRegenerateResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.RecoveryRegenerateResult{}, err
	}
	defer done()
	return f.state.features.mfaOTPEnrollment.regenerate.RecoveryRegenerate(w, r)
}
func (f composedMFAOTPRegeneration) RecoverRecoveryRegenerate(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.RecoveryRegenerateResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.RecoveryRegenerateResult{}, err
	}
	defer done()
	return f.state.features.mfaOTPEnrollment.regenerate.RecoverRecoveryRegenerate(w, q, caller)
}

// MFAOTPOrganizationActionNamespace is the permanent ledger of the OTP
// proof purposes for organization owner actions.
const MFAOTPOrganizationActionNamespace = "identity_mfa_otp_organization_actions"

// appendMFAOTPOrganizationActionHistory widens the OTP proof purposes after
// the recovery-regeneration validation, in its own ledger.
func appendMFAOTPOrganizationActionHistory(ctx context.Context, catalog []migrationHistory, index int) ([]migrationHistory, error) {
	regeneration, err := (mfapg.OTPRecoveryRegenerationMigrationSource{Base: fixedMigrationSource(catalog[index].history), Version: 26, ValidationVersion: 27}).Load(ctx)
	if err != nil {
		return nil, err
	}
	steps, err := (mfapg.OTPOrganizationActionFactorMigrationSource{Base: fixedMigrationSource(regeneration), Version: 43, ValidationVersion: 44, CutoverVersion: 45}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: MFAOTPOrganizationActionNamespace, history: steps[len(steps)-3:],
		owners: map[migrations.Version]ModuleID{43: "identity/mfa/postgres", 44: "identity/mfa/postgres", 45: "identity/mfa/postgres"},
		guards: []migrationGuard{
			{version: 45, schema: "identity_mfa", constraints: []string{"otp_factor_verifications.otp_factor_verifications_used_purpose_check"}, constraintValue: "identity.organization.owner-transfer"},
		}}), nil
}

func appendMFAOTPRegenerationHistory(ctx context.Context, catalog []migrationHistory, index int) ([]migrationHistory, error) {
	// Retain the complete published disable prefix before this independent
	// suffix. A later disable selection must not narrow the installed constraint;
	// later replacement history does not change original proof-use purposes.
	steps, err := (mfapg.OTPRecoveryRegenerationMigrationSource{Base: fixedMigrationSource(catalog[index].history), Version: 26, ValidationVersion: 27}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_mfa_otp_regeneration", history: steps[len(steps)-2:], owners: map[migrations.Version]ModuleID{26: "identity/mfa/postgres", 27: "identity/mfa/postgres"}, guards: []migrationGuard{{version: 27, schema: "identity_mfa", constraints: []string{"otp_factor_verifications.otp_factor_verifications_used_purpose_check"}, constraintValue: "identity.mfa.recovery-regenerate"}}}), nil
}
