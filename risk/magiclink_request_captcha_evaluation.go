package risk

import "context"

// EvaluateMagicLinkRequestWithCaptcha evaluates only the explicitly selected
// non-issuing MagicLink request. The trusted bounded reader must resolve
// authenticated use for the exact tenant, consuming command and original
// anonymous pre-auth flow. Missing, stale or unrelated use never falls back to
// a generic source. Other risk sources, counters and required audit retain
// their existing ordering and failure policy. This decision neither consumes
// evidence nor authorizes issuance: the native request command must reserve
// and finalize the same use under current authority.
func (e Evaluator) EvaluateMagicLinkRequestWithCaptcha(ctx context.Context, request EvaluateRequest, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateAnonymousCaptcha(ctx, request, magicLinkRequestCaptchaAction, read)
}
