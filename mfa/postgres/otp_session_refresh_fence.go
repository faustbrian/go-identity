package mfapostgres

import (
	"context"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequirePasswordOTPSessionRefreshFactor fences the original confirmed OTP
// enrollment, current verified recipient and account-wide factor generation of
// a completed password/OTP session in exact native self-owned refresh Work.
// TOTP, recovery, passkey and single-factor OTP are separate profiles; this does
// not broaden RequireOTPSessionFactor's incumbent action allowlist.
//
// The registered session owner must authenticate possession and the original
// committed password/MFA history, fence directory, password, authorization and
// source session/family, and recheck temporal validity after waits. Call in Apply
// and final checks with the unchanged original session, propagating every error
// to abort. Locks follow account, factor generation, then enrollment/recipient
// and remain coordinator-owned. No OTP, continuation, proof, generation or
// freshness is consumed, changed or renewed; historical child expiry does not
// determine current session validity. Missing/stale authority denies, storage
// failures return redacted unavailable errors, and cancellation is preserved.
func RequirePasswordOTPSessionRefreshFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return invalidAuthority()
	}
	spec, factor, err := passwordOTPSessionRefreshFactorInput(record, binding, feature, life)
	if err != nil {
		return err
	}
	err = requireOTPSessionFactor(ctx, w, binding, spec.UserID, factor.FactorID, OTPSessionFactorState{
		EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion,
	})
	if contextErr := identity.CallerCause(ctx); contextErr != nil {
		return contextErr
	}
	return err
}

func passwordOTPSessionRefreshFactorInput(record session.Session, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan) (session.SessionSpec, session.MFAAuthenticationSpec, error) {
	deny := func() (session.SessionSpec, session.MFAAuthenticationSpec, error) {
		return session.SessionSpec{}, session.MFAAuthenticationSpec{}, invalidAuthority()
	}
	spec, err := record.Bindings()
	factor, factorErr := record.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || spec.Authentication.Kind != session.AuthenticationVerified ||
		spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor ||
		spec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || factor.Method != "otp" ||
		string(factor.PrimaryCommandID) != string(spec.Authentication.Proof.ID) {
		return deny()
	}
	if _, continued := record.CredentialContinuation(); continued {
		return deny()
	}
	vector, err := spec.Authority.Bindings()
	key, keyErr := FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil || keyErr != nil || vector.Organization.Present || vector.Passkey.Present || !vector.Factor.Present ||
		vector.Factor.Binding.ScopeKey != key || vector.Factor.Binding.Version != factor.FactorAuthorityVersion {
		return deny()
	}
	operation := session.RotateOperation()
	descriptor := kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
	if feature.Contributor != descriptor || feature.Operation != operation || binding.ValidateFor(operation) != nil ||
		binding.TenantID != spec.TenantID || binding.UserID != spec.UserID || binding.RecordID != spec.SessionID ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(spec.UserID) {
		return deny()
	}
	if spec.Version == 0 || spec.Version == ^uint64(0) ||
		life != (kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: spec.Version, AfterVersion: spec.Version + 1}) {
		return deny()
	}
	return spec, factor, nil
}
