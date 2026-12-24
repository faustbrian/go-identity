package passwordpostgres

import (
	"context"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// The checks in this package follow the clock policy documented on package
// identity. Database-time checks judge application stamps (reauthentication
// proofs, browser sessions, risk admissions and their signals) at
// identity.DeadlineInstant(dbNow, stamps...), and application-clock checks
// judge database-stamped grants at identity.DeadlineInstant(appNow, stamps...).
// Only deadlines are decided on the clock the check reads, and a stamp more
// than identity.MaximumStampLead ahead of it is refused.

// signalStamps returns the non-zero application stamps of risk signals: the
// policy requires ObservedAt and CheckedAt to lie at or before the judging
// instant. Unknown, unavailable and skipped signals carry no stamp.
func signalStamps(signals []risk.Signal) []time.Time {
	out := make([]time.Time, 0, 2*len(signals))
	for _, s := range signals {
		if !s.ObservedAt.IsZero() {
			out = append(out, s.ObservedAt)
		}
		if !s.CheckedAt.IsZero() {
			out = append(out, s.CheckedAt)
		}
	}
	return out
}

// assessmentScope returns scope judged at the instant at which signals
// stamped on another clock are assessed against now.
func assessmentScope(scope risk.Context, now time.Time, signals []risk.Signal) (risk.Context, error) {
	at, err := identity.DeadlineInstant(now, signalStamps(signals)...)
	if err != nil {
		return risk.Context{}, err
	}
	scope.Now = at
	return scope, nil
}

// checkAuthenticationAcross runs CheckAt at the instant at which the
// admission's application-stamped scope is judged against now. A zero
// admission keeps CheckAt's own refusal.
func checkAuthenticationAcross(ctx context.Context, a risk.AuthenticationAdmission, now time.Time) error {
	stamp := a.Prepared().Scope.Now
	if stamp.IsZero() || now.IsZero() {
		return a.CheckAt(ctx, now)
	}
	at, err := identity.DeadlineInstant(now, stamp)
	if err != nil {
		return risk.ErrInvalidAuthenticationAdmission
	}
	return a.CheckAt(ctx, at)
}

// checkProtectedAcross is checkAuthenticationAcross for a protected-provider
// admission.
func checkProtectedAcross(ctx context.Context, a risk.ProtectedProviderAdmission, now time.Time) error {
	stamp := a.Prepared().Scope.Now
	if stamp.IsZero() || now.IsZero() {
		return a.CheckAt(ctx, now)
	}
	at, err := identity.DeadlineInstant(now, stamp)
	if err != nil {
		return risk.ErrInvalidProtectedProviderAdmission
	}
	return a.CheckAt(ctx, at)
}

// reauthenticationInstant returns the instant at which a check reading now
// judges a reauthentication proof issued at proofIssuedAt together with the
// original session it reauthenticates. The application clock stamps the
// proof, while the session may carry database stamps (OTP and magic-link
// sessions), so every stamp is bounded against now itself.
func reauthenticationInstant(now, proofIssuedAt time.Time, original session.Session) (time.Time, error) {
	at, err := original.DeadlineInstant(now)
	if err != nil {
		return time.Time{}, err
	}
	proof, err := identity.DeadlineInstant(now, proofIssuedAt)
	if err != nil {
		return time.Time{}, err
	}
	if at.Before(proof) {
		at = proof
	}
	return at, nil
}

// verificationInstant returns the instant at which an application-clock check
// judges an identifier partition whose VerifiedAt times the database stamped
// (identity.Verification.Validate refuses a VerifiedAt after its now). A
// zero now or a stamp beyond identity.MaximumStampLead returns now, so the
// identifier check itself refuses the partition with its own error.
func verificationInstant(now time.Time, state identity.IdentifierState) time.Time {
	stamps := make([]time.Time, 0, len(state.Verifications))
	for _, v := range state.Verifications {
		if !v.VerifiedAt.IsZero() {
			stamps = append(stamps, v.VerifiedAt)
		}
	}
	at, err := identity.DeadlineInstant(now, stamps...)
	if err != nil {
		return now
	}
	return at
}

// admissionInstant returns the instant at which a database-time check judges
// a risk admission prepared on the application clock (scope.Now) together
// with the signals assessed under it.
func admissionInstant(now time.Time, scope risk.Context, facts []risk.Signal) (time.Time, error) {
	return identity.DeadlineInstant(now, append(signalStamps(facts), scope.Now)...)
}

// grantInstant returns the instant at which an application-clock check judges
// a capability grant the database clock stamped (password reset, phone reset
// and registration verification grants). A zero now or a grant stamp beyond
// identity.MaximumStampLead returns now, so the grant check itself refuses
// with its own error.
func grantInstant(now time.Time, grant capability.Grant) time.Time {
	p := grant.Payload()
	if p.IssuedAt.IsZero() || p.NotBefore.IsZero() {
		return now
	}
	at, err := identity.DeadlineInstant(now, p.IssuedAt, p.NotBefore)
	if err != nil {
		return now
	}
	return at
}

// crossClockVerifySkew is the payload tolerance for capability.Verify on the
// application clock of a grant the database clock stamped. go-capability
// applies it to payload validity only, never to key activation; every caller
// then authorizes the grant at grantInstant, which judges its expiry no
// earlier than now and refuses a stamp beyond identity.MaximumStampLead.
const crossClockVerifySkew = identity.MaximumStampLead

// flowInstant returns the instant at which a database-time check judges a
// browser pre-auth flow the application clock stamped. A zero now or a flow
// stamp beyond identity.MaximumStampLead returns now, so the flow check
// itself refuses it.
func flowInstant(now time.Time, flow session.PreAuthTransaction) time.Time {
	f, err := flow.Bindings()
	if err != nil {
		return now
	}
	at, err := identity.DeadlineInstant(now, f.Binding.IssuedAt)
	if err != nil {
		return now
	}
	return at
}

// signinFlowInstant returns the instant at which a sign-in check reading now
// judges the browser flow and further application stamps, such as the signed
// primary proof. Each stamp may lead now by at most identity.MaximumStampLead.
func signinFlowInstant(now time.Time, flow session.PreAuthTransaction, stamps ...time.Time) (time.Time, error) {
	f, err := flow.Bindings()
	if err != nil {
		return time.Time{}, err
	}
	return identity.DeadlineInstant(now, append([]time.Time{f.Binding.IssuedAt}, stamps...)...)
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

// verifyDatabaseStampedGrant verifies a capability the database clock
// stamped on the application clock at now, then authorizes it at
// grantInstant. Verification tolerates crossClockVerifySkew on payload
// validity, which also extends its expiry, so authorize is mandatory: it
// judges the grant's own not-before and exclusive expiry at grantInstant,
// never before now. A grant past its expiry by less than the skew verifies
// but is refused here.
func verifyDatabaseStampedGrant(ctx context.Context, token string, resolver capability.Resolver, issuer string, now time.Time, authorize func(capability.Grant, time.Time) error) (capability.Grant, error) {
	grant, err := capability.Verify(ctx, token, resolver, capability.VerifyOptions{Issuer: issuer, Now: now, Skew: crossClockVerifySkew, Limits: capability.DefaultLimits()})
	if err != nil {
		return capability.Grant{}, err
	}
	if err := authorize(grant, grantInstant(now, grant)); err != nil {
		return capability.Grant{}, err
	}
	return grant, nil
}
