package risk

import "context"

// EvaluateAnonymousSigninWithCaptcha evaluates only explicitly selected,
// non-issuing identity.anonymous.signin. flow is the complete server-resolved
// anonymous pre-auth binding. The bounded reader must resolve authenticated
// opaque use for that exact original flow and consuming command, obey
// cancellation, own cleanup and be safe for concurrent calls. Missing,
// unavailable or expired evidence fails closed without a generic source or
// renewed validity. Mandatory signals, counters and audit remain unchanged.
// This prepares admission only; current authority, one-use reservation and
// atomic finalization with identity/session creation remain native-owned.
func (e Evaluator) EvaluateAnonymousSigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateSigninWithCaptcha(ctx, request, flow, anonymousSigninCaptchaAction, read)
}
