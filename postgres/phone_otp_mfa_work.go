package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// PhoneOTPMFAChallengeContributor selects the native phone-SMS primary followed
// by enrolled TOTP, never a session-producing or generic OTP workflow. The same
// comparable owner must implement all counted/reservation/consumption phases,
// authenticate original recipient/browser/remember custody before comparison,
// and repeat current factor/policy and absolute-expiry fences at final commit.
// ValidatePhoneOTPMFAChallenge is pure and must match its original command and
// frozen continuation. Apply persists original primary/continuation state and
// stages the existing capability owner's one child in this sole checked Work.
// No interface implementation or returned metadata supplies authentication.
type PhoneOTPMFAChallengeContributor interface {
	FeatureCommitContributor
	FeatureInputAdmissionContributor
	OTPExecutionContributor
	ValidatePhoneOTPMFAChallenge(identity.Command, MFAContinuationPlan) error
}

func validatePhoneOTPMFAChallenge(owner FeatureExecutionContributor, command identity.Command, p CommandPlan) error {
	native, ok := owner.(PhoneOTPMFAChallengeContributor)
	spec, feature := command.Feature()
	_, code := command.OneTimeCode()
	_, preauth := command.PreAuthCookie()
	_, session := command.SessionToken()
	if !ok || !feature || !code || !preauth || session || !validPhoneOTPMFAPlanMode(spec.Binding, p, false) || spec.Operation != p.Feature.Operation {
		return invalidPlan()
	}
	return native.ValidatePhoneOTPMFAChallenge(command, *p.MFAContinuation)
}

// PhoneOTPMFAChallenge returns original non-final scope only to the exact native
// feature owner in its protected Apply, after the coordinator checked the same
// consuming OTP reservation. Metadata-only, input-admission, returned, foreign
// and closed handles deny. This copy grants no authority or transport delivery.
func (w Work) PhoneOTPMFAChallenge(owner PhoneOTPMFAChallengeContributor) (MFAContinuationPlan, error) {
	if _, _, _, err := w.FeatureCommandIdentity(owner); err != nil {
		return MFAContinuationPlan{}, err
	}
	binding, err := w.OTPConsumption(owner)
	if err != nil {
		return MFAContinuationPlan{}, err
	}
	p := w.state.execution.reservation.plan
	if p.issuance == nil || !validPhoneOTPMFAPlanMode(binding.Command, p.snapshot(), false) {
		return MFAContinuationPlan{}, invalidWork()
	}
	return *cloneMFAContinuationPlan(p.mfaContinuation), nil
}

// PhoneOTPMFAChallenge returns the original challenge only in the exact native
// participant's recovery invocation. It never compares a code, issues proof,
// renews the continuation or substitutes current authority for original custody.
func (w RecoveryWork) PhoneOTPMFAChallenge(owner PhoneOTPMFAChallengeContributor) (MFAContinuationPlan, error) {
	b, _, _, err := w.FeatureScope(owner)
	if err != nil || w.state.plan.issuance == nil || !validPhoneOTPMFAPlanMode(b, w.state.plan.snapshot(), false) {
		return MFAContinuationPlan{}, invalidWork()
	}
	return *cloneMFAContinuationPlan(w.state.plan.mfaContinuation), nil
}

// QueryPhoneOTPMFAChallenge uses the original command journal and disclosure
// policy to distinguish phone-MFA history from ordinary phone signin. Only a
// committed observation carries challenge metadata; none carries credentials.
// Context, bounds, cancellation and authorization remain query-owner contracts.
func (c *Coordinator) QueryPhoneOTPMFAChallenge(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (MFAContinuationPlan, CommandRecord, bool, error) {
	if q.OperationID != "identity.phone.signin" || q.UserID != "" || q.AnonymousFlowID == "" || q.RecordID != "" {
		return MFAContinuationPlan{}, CommandRecord{}, false, identity.InvalidInputError{Field: "phone_otp_mfa_query"}
	}
	return c.queryPrimaryMFAChallenge(ctx, q, caller, phoneOTPMFAOperation)
}
