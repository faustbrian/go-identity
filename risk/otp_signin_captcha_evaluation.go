package risk

import "context"

// EvaluateOTPSigninWithCaptcha evaluates only explicitly selected, non-issuing
// identity.otp.signin. flow is the complete server-resolved original anonymous
// pre-auth binding. The bounded reader must resolve authenticated opaque use
// for that exact flow and consuming command, obey cancellation, own cleanup and
// support concurrent calls. Missing, foreign, unavailable, panicking or expired
// evidence fails closed without generic CAPTCHA fallback or renewed validity.
// Existing mandatory signals, counter phases and audit ownership are unchanged.
// This prepares abuse admission only: OTP consumption, current account and flow
// authority, one-use CAPTCHA reservation and atomic session finalization remain
// with the native command. It does not cover send, check or phone signin.
func (e Evaluator) EvaluateOTPSigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateSigninWithCaptcha(ctx, request, flow, otpSigninCaptchaAction, read)
}
