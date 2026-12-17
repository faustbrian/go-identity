package passwordpostgres

import (
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// signinCommitInstant returns the instant at which a database-time sign-in
// check judges evidence the application clock stamped: the browser flow, the
// risk admission scope and any further stamps such as the signed primary
// proof and the issued session. Not-before belongs to the stamping clock;
// database time decides the deadlines through identity.DeadlineInstant, which
// refuses a stamp more than identity.MaximumStampLead ahead of it.
func signinCommitInstant(database time.Time, flow session.PreAuthTransaction, admitted time.Time, stamps ...time.Time) (time.Time, error) {
	f, err := flow.Bindings()
	if err != nil {
		return time.Time{}, err
	}
	all := make([]time.Time, 0, len(stamps)+2)
	all = append(all, f.Binding.IssuedAt, admitted)
	all = append(all, stamps...)
	return identity.DeadlineInstant(database, all...)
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
func trustedDevicePrimaryTimeValid(spec session.SessionSpec, scope mfa.ContinuationSpec, primary auth.Proof, audience string, database time.Time) bool {
	at, err := identity.DeadlineInstant(database, spec.IssuedAt, primary.IssuedAt)
	if err != nil {
		return false
	}
	return at.Before(scope.ExpiresAt) && primary.Validate(auth.ProofUse{Tenant: string(scope.TenantID), Subject: string(scope.SubjectID), Audience: audience, Purpose: session.PasswordMFAPrimaryPurpose, Now: at}) == nil
}
