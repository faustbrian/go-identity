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
