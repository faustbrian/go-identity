package risk

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// EvaluateMagicLinkRequestWithCaptcha evaluates only the explicitly selected
// non-issuing MagicLink request. The trusted bounded reader must resolve
// authenticated use for the exact tenant, consuming command and original
// anonymous pre-auth flow. Missing, stale or unrelated use never falls back to
// a generic source. Other risk sources, counters and required audit retain
// their existing ordering and failure policy. This decision neither consumes
// evidence nor authorizes issuance: the native request command must reserve
// and finalize the same use under current authority.
//
// request.Context.Attempt scopes velocity to one admission attempt, so every
// retry of the same consuming command is counted. consumer is that consuming
// request command; the use must name it, never the attempt.
func (e Evaluator) EvaluateMagicLinkRequestWithCaptcha(ctx context.Context, request EvaluateRequest, consumer identity.CommandID, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	if _, err := identity.ParseCommandID(string(consumer)); err != nil {
		return evaluationFailure(ErrInvalidContext)
	}
	return e.evaluateAnonymousCaptchaFor(ctx, request, magicLinkRequestCaptchaAction, string(consumer), read)
}
