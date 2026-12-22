package risk

import "context"

// EvaluateOTPSendWithCaptcha evaluates only explicitly selected, non-issuing
// identity.otp.send. flow is the complete server-resolved original anonymous
// pre-auth binding. The bounded reader must resolve authenticated opaque use
// for that exact flow and consuming command, obey cancellation, own cleanup and
// support concurrent calls. Missing, foreign, unavailable, panicking or expired
// evidence fails closed without generic CAPTCHA fallback or renewed validity.
// Existing mandatory signals, counter phases and audit ownership are unchanged.
// This prepares abuse admission only: delivery, current flow authority,
// one-use CAPTCHA reservation and atomic send commit remain with the native
// command. It does not cover signin, check or phone verification sends.
func (e Evaluator) EvaluateOTPSendWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateSigninWithCaptcha(ctx, request, flow, otpSendCaptchaAction, read)
}
