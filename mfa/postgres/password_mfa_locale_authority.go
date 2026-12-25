package mfapostgres

import (
	"context"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequireMFAPasswordLocaleSessionFactors fences the original confirmed TOTP
// enrollment and account-wide factor generation of a completed password/TOTP
// session only in exact native self-owned locale-preference mutation Work.
// OTP, recovery-code, passkey and organization sessions are not this profile.
// This does not broaden RequireTOTPSessionFactor's operation allowlist.
//
// The registered locale owner must authenticate bearer possession, fence the
// original directory, password, authorization and session/family, enforce CSRF
// and recheck temporal validity after waits. Call in Apply and final checks and
// propagate every error to abort Work. Account, factor-authority and enrollment
// locks remain owned by the coordinator. No factor attempt, secret, generation,
// proof, session or freshness is created, consumed, changed or renewed here.
func RequireMFAPasswordLocaleSessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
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
	spec, factor, err := passwordMFALocaleSessionFactorInput(record, binding, feature, life)
	if err != nil {
		return err
	}
	return requireTOTPSessionFactor(ctx, w, binding, spec.UserID, factor.FactorID, TOTPSessionFactorState{
		EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion,
	})
}

func passwordMFALocaleSessionFactorInput(record session.Session, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan) (session.SessionSpec, session.MFAAuthenticationSpec, error) {
	deny := func() (session.SessionSpec, session.MFAAuthenticationSpec, error) {
		return session.SessionSpec{}, session.MFAAuthenticationSpec{}, invalidAuthority()
	}
	spec, err := record.Bindings()
	factor, factorErr := record.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || spec.Authentication.Kind != session.AuthenticationVerified ||
		spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor ||
		spec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || factor.Method != "totp" ||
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
	if !localePreferenceSessionFactorConsumer(binding, feature, life) || binding.TenantID != spec.TenantID ||
		binding.UserID != spec.UserID || binding.AnonymousFlowID != "" ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(spec.UserID) {
		return deny()
	}
	return spec, factor, nil
}
