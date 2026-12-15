package risk

import "context"

// EvaluatePasskeySigninWithCaptcha evaluates only explicitly selected,
// non-issuing identity.passkey.signin-verify. flow must bind the complete trusted
// anonymous pre-auth context, and read must resolve authenticated opaque use
// for that exact original flow and consuming command. The reader receives a
// bounded context, must obey cancellation, own cleanup and support concurrent
// calls. Missing, foreign, unavailable, panicking or expired evidence fails
// closed without a generic CAPTCHA source or renewed validity. Existing
// mandatory signals, counter scopes and audit remain unchanged. This prepares
// admission only; assertion verification, current durable authority, one-use
// reservation and atomic finalization remain with the native command. It does
// not cover options, registration or MFA security-key assertions.
func (e Evaluator) EvaluatePasskeySigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateSigninWithCaptcha(ctx, request, flow, passkeySigninCaptchaAction, read)
}
