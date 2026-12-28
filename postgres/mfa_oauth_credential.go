package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// RequireMFAOAuthCredential checks the exact original provider credential of
// an identity/oauth MFA primary for the subject frozen in this native
// anonymous MFA completion plan (totp, otp, recovery-code or security-key).
// The child must already be provisionally consumed in this same Work. Apply
// and final checks retain the user/credential locks, share the live linked
// account row and repeat database-time expiry; every live failure poisons
// Work. It never changes the command's anonymous scope or creates a proof,
// session or transaction. The native owner must independently authenticate
// the original signin, browser, child and factor and authorize the operation.
func (w Work) RequireMFAOAuthCredential(ctx context.Context, owner MFACompletionContributor, expected CredentialAdmission) (time.Time, error) {
	if err := w.usable(); err != nil {
		return time.Time{}, err
	}
	if ctx == nil {
		return time.Time{}, w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	b, _, _, err := w.FeatureScope(owner)
	if err != nil || !w.state.mfaConsumed || w.state.execution == nil || w.state.execution.reservation == nil || w.state.execution.reservation.plan == nil {
		return time.Time{}, w.fail(ctx, invalidWork())
	}
	p := w.state.execution.reservation.plan
	if p.mfaCompletion == nil || p.capability == nil || p.capability.Purpose != "identity.mfa.complete" || p.capability.MaxUses != 1 || p.capability.CapabilityID != string(p.mfaCompletion.ID) {
		return time.Time{}, w.fail(ctx, invalidWork())
	}
	selected, err := mfaOAuthCredentialBinding(b, *p.mfaCompletion, expected)
	if err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	// Preserve the existing user/credential-before-account lock order.
	now, err := w.requireActiveCredential(ctx, selected, expected)
	if err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	return w.requireLinkedProviderCredential(ctx, now, expected)
}

// RequireMFAOAuthPreparationCredential checks the original OAuth provider
// credential's current eligibility only during the exact native owner's
// input-admission callback, before any factor is compared or child consumed.
// command must retain the coordinator's original opaque custody and its
// frozen anonymous completion plan; the subject comes from that plan, never a
// caller. Lock order, expiry and poisoning match RequireMFAOAuthCredential,
// which Apply and final checks still require.
func (w Work) RequireMFAOAuthPreparationCredential(ctx context.Context, owner MFACompletionContributor, command identity.Command, expected CredentialAdmission) (time.Time, error) {
	if err := w.usable(); err != nil {
		return time.Time{}, err
	}
	if ctx == nil {
		return time.Time{}, w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	b, _, _, err := w.FeatureScope(owner)
	p := w.state.featurePreparationPlan
	if err != nil || p == nil || w.state.featurePreparationCommand == nil || *w.state.featurePreparationCommand != command || p.binding != b || p.registry != w.state.registry || w.state.featureApplying || w.state.mfaConsumed || w.state.mfaFinalized || p.mfaCompletion == nil || p.capability == nil || p.capability.Purpose != "identity.mfa.complete" || p.capability.MaxUses != 1 || p.capability.CapabilityID != string(p.mfaCompletion.ID) {
		return time.Time{}, w.fail(ctx, invalidWork())
	}
	selected, err := mfaOAuthCredentialBinding(b, *p.mfaCompletion, expected)
	if err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	now, err := w.requireActiveCredential(ctx, selected, expected)
	if err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	return w.requireLinkedProviderCredential(ctx, now, expected)
}

// RequireOAuthCredential applies the identical exact-subject OAuth provider
// credential check before counted TOTP comparison or denial. It borrows only
// this native callback's scope, SQL budget and cancellation; nothing is
// consumed, compared, charged or granted, and failures poison Work.
func (w MFATOTPAttemptWork) RequireOAuthCredential(ctx context.Context, owner MFATOTPAttemptContributor, expected CredentialAdmission) (time.Time, error) {
	if err := w.usable(); err != nil {
		return time.Time{}, err
	}
	b, err := w.Binding(owner)
	return requireMFAAttemptOAuthCredential(ctx, w.state, b.Command, b.Plan, err, expected)
}

// RequireOAuthCredential applies the OAuth provider credential check before
// a counted secondary-OTP comparison or denial, as the TOTP twin does.
func (w MFAOTPAttemptWork) RequireOAuthCredential(ctx context.Context, owner MFAOTPAttemptContributor, expected CredentialAdmission) (time.Time, error) {
	if err := w.usable(); err != nil {
		return time.Time{}, err
	}
	b, err := w.Binding(owner)
	return requireMFAAttemptOAuthCredential(ctx, w.state, b.Command, b.Plan, err, expected)
}

// RequireOAuthCredential applies the OAuth provider credential check before a
// counted recovery-code comparison or burn, as the TOTP twin does.
func (w MFARecoveryAttemptWork) RequireOAuthCredential(ctx context.Context, owner MFARecoveryAttemptContributor, expected CredentialAdmission) (time.Time, error) {
	if err := w.usable(); err != nil {
		return time.Time{}, err
	}
	b, err := w.Binding(owner)
	return requireMFAAttemptOAuthCredential(ctx, w.recoveryState, b.Command, b.Plan, err, expected)
}

// requireMFAAttemptOAuthCredential selects the plan's frozen subject, fences
// its active provider credential and the live, unexpired linked account.
func requireMFAAttemptOAuthCredential(ctx context.Context, state *mfaAttemptState, binding identity.CommandBinding, plan MFACompletionPlan, bindingErr error, expected CredentialAdmission) (time.Time, error) {
	native, original, err := otpAuthorityScope(ctx, state.work, binding, bindingErr)
	if err != nil {
		return time.Time{}, err
	}
	selected, err := mfaOAuthCredentialBinding(original, plan, expected)
	if err != nil {
		return time.Time{}, otpAuthorityFailure(ctx, native, err)
	}
	now, err := native.requireActiveCredential(ctx, selected, expected)
	if err != nil {
		return time.Time{}, otpAuthorityFailure(ctx, native, err)
	}
	now, err = native.requireLinkedProviderCredential(ctx, now, expected)
	if err != nil {
		return time.Time{}, otpAuthorityFailure(ctx, native, err)
	}
	return now, nil
}

// requireLinkedProviderCredential shares the live linked account row of an
// active provider credential and refuses an expired link at database time.
func (w Work) requireLinkedProviderCredential(ctx context.Context, now time.Time, expected CredentialAdmission) (time.Time, error) {
	rows, err := w.Query(ctx, linkedProviderCredentialSelect+` FOR SHARE OF a,m`, providerSessionCredentialArgs(expected)...)
	if err != nil {
		return time.Time{}, err
	}
	expires, err := linkedProviderExpiry(rows)
	if err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	if expires != nil && !now.Before(*expires) {
		return time.Time{}, w.fail(ctx, identity.ForbiddenError{})
	}
	return now, nil
}

// mfaOAuthCredentialBinding selects only the plan's frozen subject for the
// existing owner's local eligibility lookup. Journal, policy, audit and
// recovery retain the original anonymous completion command unchanged.
func mfaOAuthCredentialBinding(b identity.CommandBinding, p MFACompletionPlan, e CredentialAdmission) (identity.CommandBinding, error) {
	completion := b.SchemaVersion == 1 && (b.OperationID == "identity.mfa.totp-verify" && b.SchemaID == "mfa-totp-verify" ||
		b.OperationID == "identity.mfa.otp-verify" && b.SchemaID == "mfa-otp-verify" ||
		b.OperationID == "identity.mfa.recovery-use" && b.SchemaID == "mfa-recovery-use" ||
		b.OperationID == "identity.mfa.security-key-assert-verify" && b.SchemaID == "mfa-security-key-assert-verify")
	if !completion || b.UserID != "" || b.AnonymousFlowID == "" || p.UserID == "" || !validProviderSessionCredential(e) || e.Credential.Validate(b.TenantID, p.UserID) != nil {
		return identity.CommandBinding{}, invalidWork()
	}
	b.UserID = p.UserID
	return b, nil
}
