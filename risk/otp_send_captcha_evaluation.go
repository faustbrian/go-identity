package risk

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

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
//
// request.Context.Attempt scopes velocity to one admission attempt, so every
// retry of the same consuming command is counted. consumer is that consuming
// send command; the use must name it, never the attempt.
func (e Evaluator) EvaluateOTPSendWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, consumer identity.CommandID, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	if _, err := identity.ParseCommandID(string(consumer)); err != nil {
		return evaluationFailure(ErrInvalidContext)
	}
	return e.evaluateFlowCaptcha(ctx, request, flow, otpSendCaptchaAction, string(consumer), read)
}
