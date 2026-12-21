package postgres

import identity "github.com/faustbrian/go-identity"

// PhoneOTPMFAChallenge borrows the frozen selected continuation only during the
// exact native owner's counted OTP callback. User and factor version must match
// original native custody; ordinary phone signin, foreign/returned handles and
// substituted expectations deny before a factor query or code comparison.
// This owned scalar copy is not factor authority, checked OTP or a Work handle.
func (w OTPAttemptWork) PhoneOTPMFAChallenge(owner PhoneOTPMFAChallengeContributor, user identity.UserID, factorVersion uint64) (MFAContinuationPlan, error) {
	b, err := w.Binding(owner)
	if err != nil {
		return MFAContinuationPlan{}, err
	}
	return phoneOTPMFAFactorScope(b.Command, w.state.work.state.execution.reservation.plan, user, factorVersion)
}

// PhoneOTPMFAChallenge borrows the same frozen phone-MFA user/version only in
// this exact native owner's active OTP reservation/rebind callback. It performs
// no comparison, mutation or authority renewal and exposes no general Work.
func (w OTPReservationWork) PhoneOTPMFAChallenge(owner PhoneOTPMFAChallengeContributor, user identity.UserID, factorVersion uint64) (MFAContinuationPlan, error) {
	b, err := w.Binding(owner)
	if err != nil {
		return MFAContinuationPlan{}, err
	}
	return phoneOTPMFAFactorScope(b.Command, w.state.plan, user, factorVersion)
}

// PhoneOTPMFAChallenge selects the original continuation in this exact owner's
// current-check callback. Wrong phase, ordinary phone OTP and changed native
// recipient/generation deny; no code, general Work or factor verdict is lent.
func (w OTPApplyWork) PhoneOTPMFAChallenge(owner PhoneOTPMFAChallengeContributor, user identity.UserID, factorVersion uint64) (MFAContinuationPlan, error) {
	b, err := w.Binding(owner)
	if err != nil {
		return MFAContinuationPlan{}, err
	}
	return phoneOTPMFAFactorScope(b.Command, w.state.reservation.plan, user, factorVersion)
}

// PhoneOTPMFAChallenge lends unchanged selected scope during this exact owner's
// finalization callback. It cannot replace the original recipient, policy or
// factor version, renew expiry, create authentication or bypass the final fence.
func (w OTPFinalizeWork) PhoneOTPMFAChallenge(owner PhoneOTPMFAChallengeContributor, user identity.UserID, factorVersion uint64) (MFAContinuationPlan, error) {
	b, err := w.Binding(owner)
	if err != nil {
		return MFAContinuationPlan{}, err
	}
	return phoneOTPMFAFactorScope(b.Command, w.state.reservation.plan, user, factorVersion)
}

func phoneOTPMFAFactorScope(b identity.CommandBinding, p *admittedKernelPlan, user identity.UserID, factorVersion uint64) (MFAContinuationPlan, error) {
	if p == nil || p.binding != b || !validPhoneOTPMFAPlanMode(b, p.snapshot(), false) || p.mfaContinuation.UserID != user || factorVersion == 0 || p.mfaContinuation.FactorVersion != factorVersion {
		return MFAContinuationPlan{}, invalidWork()
	}
	return *cloneMFAContinuationPlan(p.mfaContinuation), nil
}
