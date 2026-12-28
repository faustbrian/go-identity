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
	return RequireEmailOTPResetRequestPreparationSelected(ctx, w, owner, command, user, FactorProfiles{OTP: true})
}

// RequireEmailOTPResetRequestPreparationSelected is the request fence with the
// consumer's installed FactorProfiles: a pending security key then denies the
// reset like a pending TOTP or OTP factor. Pass the same profiles to every MFA
// owner.
func RequireEmailOTPResetRequestPreparationSelected(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor, command identity.Command, user identity.UserID, profiles FactorProfiles) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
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
	return requireEmailOTPResetFactors(ctx, w, b, user, 0, profiles)
}

// RequireEmailOTPResetPreparation authenticates the unchanged compound reset
// input and original nonzero MFA generation before password preparation. Its
// lock lasts only through the current Work; final mutation must reacquire it.
// It confers no OTP, capability, cookie or password authority independently.
func RequireEmailOTPResetPreparation(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor, command identity.Command, user identity.UserID, expectedVersion uint64) (mfa.FactorAuthority, error) {
	return RequireEmailOTPResetPreparationSelected(ctx, w, owner, command, user, expectedVersion, FactorProfiles{OTP: true})
}

// RequireEmailOTPResetPreparationSelected is the compound reset fence with the
// consumer's installed FactorProfiles. Pass the same profiles to every owner.
func RequireEmailOTPResetPreparationSelected(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor, command identity.Command, user identity.UserID, expectedVersion uint64, profiles FactorProfiles) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil || expectedVersion == 0 {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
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
	return requireEmailOTPResetFactors(ctx, w, b, user, expectedVersion, profiles)
}

// Native TOTP/OTP enrollment writers lock the authoritative row before pending
// mutation and advance its generation (totp_enrollment.go, otp_enrollment.go).
// Retain that lock while checking both real pending owners; absent owner storage
// is unknown, never empty. Ordinary email-link recovery keeps its existing policy.
func requireEmailOTPResetFactors(ctx context.Context, w kernel.Work, b identity.CommandBinding, user identity.UserID, expectedVersion uint64, profiles FactorProfiles) (mfa.FactorAuthority, error) {
	profiles.OTP = true
	state, err := readKnownEmptyFactors(ctx, w, b, user, expectedVersion)
	if err != nil {
		return mfa.FactorAuthority{}, err
	}
	rows, err := w.Query(ctx, profiles.livePendingFactorsExistSQL(), string(b.TenantID), string(user))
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

var emailOTPResetPendingFactorsSQL = FactorProfiles{OTP: true}.livePendingFactorsExistSQL()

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
