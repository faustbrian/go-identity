package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireEmailOTPResetRequestPreparation selects existing known-empty MFA
// authority for the exact native email-code reset source. It locks the same
// authoritative row as ordinary email recovery; absence or enrollment denies.
// The original signed capability must retain this generation, and final Work
// must independently fence it again. This never initializes factor state.
func RequireEmailOTPResetRequestPreparation(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor, command identity.Command, user identity.UserID) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return mfa.FactorAuthority{}, err
	}
	spec, ok := command.Feature()
	if !ok || spec.Operation != identity.OTPPasswordResetRequestOperation() {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || b != spec.Binding || f.Operation != spec.Operation || !emailOTPRecoveryAuthorityScope(b, f, user, 0) {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	return requireEmailOTPResetFactors(ctx, w, b, user, 0)
}

// RequireEmailOTPResetPreparation authenticates the unchanged compound reset
// input and original nonzero MFA generation before password preparation. Its
// lock lasts only through the current Work; final mutation must reacquire it.
// It confers no OTP, capability, cookie or password authority independently.
func RequireEmailOTPResetPreparation(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor, command identity.Command, user identity.UserID, expectedVersion uint64) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil || expectedVersion == 0 {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return mfa.FactorAuthority{}, err
	}
	spec, ok := command.OTPPasswordResetInputFeature()
	if !ok {
		spec, ok = command.OTPPasswordResetFeature()
	}
	if !ok {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || b != spec.Binding || f.Operation != spec.Operation || !emailOTPRecoveryAuthorityScope(b, f, user, expectedVersion) {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	return requireEmailOTPResetFactors(ctx, w, b, user, expectedVersion)
}

// Native TOTP/OTP enrollment writers lock the authoritative row before pending
// mutation and advance its generation (totp_enrollment.go, otp_enrollment.go).
// Retain that lock while checking both real pending owners; absent owner storage
// is unknown, never empty. Ordinary email-link recovery keeps its existing policy.
func requireEmailOTPResetFactors(ctx context.Context, w kernel.Work, b identity.CommandBinding, user identity.UserID, expectedVersion uint64) (mfa.FactorAuthority, error) {
	state, err := readKnownEmptyFactors(ctx, w, b, user, expectedVersion)
	if err != nil {
		return mfa.FactorAuthority{}, err
	}
	rows, err := w.Query(ctx, emailOTPResetPendingFactorsSQL, string(b.TenantID), string(user))
	if err != nil {
		return mfa.FactorAuthority{}, identity.UnavailableError{}
	}
	defer rows.Close()
	var pending bool
	if !rows.Next() || rows.Scan(&pending) != nil || rows.Next() || rows.Err() != nil {
		return mfa.FactorAuthority{}, identity.UnavailableError{}
	}
	if pending {
		return mfa.FactorAuthority{}, identity.ForbiddenError{}
	}
	return state, nil
}

const emailOTPResetPendingFactorsSQL = `SELECT EXISTS(SELECT 1 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1)
OR EXISTS(SELECT 1 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1)`

func emailOTPRecoveryAuthorityScope(b identity.CommandBinding, f kernel.FeatureRegistration, user identity.UserID, expectedVersion uint64) bool {
	if _, err := identity.ParseIdentifierID(string(user)); err != nil {
		return false
	}
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) || b.OperationID != f.Operation.OperationID || b.SchemaID != f.Operation.SchemaID || b.SchemaVersion != f.Operation.SchemaVersion {
		return false
	}
	switch f.Operation {
	case identity.OTPPasswordResetRequestOperation():
		return b.UserID == ""
	case identity.OTPPasswordResetOperation():
		return b.UserID == user && expectedVersion != 0
	default:
		return false
	}
}
