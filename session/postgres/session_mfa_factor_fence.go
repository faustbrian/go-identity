package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// sessionOwnedMFAMethod reports a completed factor whose sessions the
// session-owned consumers admit: the last-login preference, organization
// selection and OIDC end-session.
func sessionOwnedMFAMethod(method string) bool {
	return method == "totp" || method == "otp" || method == "security-key"
}

// requireSessionMFAFactor fences a password/MFA session's original factor in
// protected Work through that factor kind's own fence. Each fence keeps its
// lock order and refuses consumers it does not admit; any other method denies.
func requireSessionMFAFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, user identity.UserID, m session.MFAAuthenticationSpec) error {
	switch m.Method {
	case "totp":
		return mfapg.RequireTOTPSessionFactor(ctx, w, owner, user, m.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	case "otp":
		return mfapg.RequireOTPSessionFactor(ctx, w, owner, user, m.FactorID, mfapg.OTPSessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	case "security-key":
		return mfapg.RequireSecurityKeySessionFactor(ctx, w, owner, user, m.FactorID, mfapg.SecurityKeySessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	}
	return identity.ForbiddenError{}
}
