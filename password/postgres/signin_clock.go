package passwordpostgres

import (
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// signinFlowInstant returns the instant at which a sign-in check reading now
// judges the browser flow and further application stamps such as the signed
// primary proof: one PreAuthTransaction.DeadlineInstant over all of them.
// Not-before belongs to the stamping clock and now decides the deadlines; a
// stamp more than identity.MaximumStampLead ahead of now is refused. The risk
// admission is not included: CheckAt judges it from the original reading.
func signinFlowInstant(now time.Time, flow session.PreAuthTransaction, stamps ...time.Time) (time.Time, error) {
	return flow.DeadlineInstant(now, stamps...)
}

// signinSessionInstant is signinFlowInstant for a check that also judges the
// session being issued: one Session.DeadlineInstant over the session's own
// stamps, the browser flow's IssuedAt and further stamps.
func signinSessionInstant(now time.Time, record session.Session, flow session.PreAuthTransaction, stamps ...time.Time) (time.Time, error) {
	f, err := flow.Bindings()
	if err != nil {
		return time.Time{}, err
	}
	return record.DeadlineInstant(now, append([]time.Time{f.Binding.IssuedAt}, stamps...)...)
}

// mfaSigninPrimaryTime judges the MFA continuation and the signed primary
// proof on database time when the challenge persists them. The application
// clock stamped both, so only their deadlines are judged on database time.
func mfaSigninPrimaryTime(continuation mfa.PartialAuthContinuation, issued time.Time, proof auth.Proof, database time.Time) error {
	at, err := identity.DeadlineInstant(database, issued, proof.IssuedAt)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := continuation.RequirePending(at); err != nil {
		return err
	}
	if !at.Before(proof.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

// trustedDevicePrimaryTimeValid judges the continuation deadline and the
// signed primary proof of a trusted-device completion on database time. The
// application clock stamped the new session and the primary proof.
func trustedDevicePrimaryTimeValid(record session.Session, scope mfa.ContinuationSpec, primary auth.Proof, audience string, database time.Time) bool {
	at, err := record.DeadlineInstant(database, primary.IssuedAt)
	if err != nil {
		return false
	}
	return at.Before(scope.ExpiresAt) && primary.Validate(auth.ProofUse{Tenant: string(scope.TenantID), Subject: string(scope.SubjectID), Audience: audience, Purpose: session.PasswordMFAPrimaryPurpose, Now: at}) == nil
}
