package risk

import "context"

// EvaluateSigninWithCaptcha evaluates only explicitly selected non-issuing
// password signin. flow is the complete server-resolved anonymous pre-auth
// binding, not request-supplied proof. The bounded reader must resolve opaque
// authenticated use for this exact flow and consuming command; it must obey
// cancellation, own cleanup and be safe for concurrent calls. Missing, foreign,
// unavailable, panicking or expired use never falls back to a generic source.
// All existing sources, counters, audit and original evidence dates remain.
// This prepares a decision before credential comparison, not authentication or
// permission to issue a session. The native command still owns current journal
// authority, one-use reservation and atomic finalization with its effect.
func (e Evaluator) EvaluateSigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	if e.state == nil {
		return evaluationFailure(ErrInvalidPolicy)
	}
	if ctx == nil {
		return evaluationFailure(ErrInvalidContext)
	}
	if err := ctx.Err(); err != nil {
		return evaluationFailure(err)
	}
	if request.Phase != NonIssuing {
		return evaluationFailure(ErrUnsupportedIssuance)
	}
	if request.Context.Operation != passwordSigninCaptchaAction || !e.state.policy.state.passwordSigninCaptcha {
		return evaluationFailure(ErrInvalidAction)
	}
	if flow.state == nil || read == nil {
		return evaluationFailure(ErrInvalidContext)
	}
	want := flow.state.input
	if want.Kind != FlowPreAuth || want.Subject != "" || want.AnonymousFlow == "" || want.Tenant != request.Context.Tenant || want.Operation != request.Context.Operation {
		return evaluationFailure(ErrInvalidContext)
	}
	return e.evaluateAnonymousCaptcha(ctx, request, passwordSigninCaptchaAction, func(call context.Context, scope Context) (CaptchaEvidenceUse, error) {
		use, err := read(call, scope)
		if err != nil {
			return CaptchaEvidenceUse{}, err
		}
		// Context has no pre-auth dimensions. Match complete signed custody here
		// before the shared source check admits command, policy and validity.
		if use.state == nil || use.state.prepared.Original.Binding.Replay.Flow != want {
			return CaptchaEvidenceUse{}, ErrInvalidSignal
		}
		return use, nil
	})
}
