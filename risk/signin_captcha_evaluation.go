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
	return e.evaluateSigninWithCaptcha(ctx, request, flow, passwordSigninCaptchaAction, read)
}

// EvaluatePhoneSigninWithCaptcha evaluates only explicitly selected,
// non-issuing identity.phone.password-signin. flow must be the complete
// server-resolved anonymous pre-auth binding. The bounded reader must resolve
// authenticated opaque use for this exact flow and consuming command, obey
// cancellation, own cleanup and be safe for concurrent calls. Missing, foreign,
// unavailable, panicking or expired use fails closed without a generic source.
// Original evidence dates, other mandatory signals and counter scopes remain
// unchanged. This prepares risk admission only: credential comparison, current
// durable authority, one-use reservation and atomic finalization remain with
// the native command. It does not cover phone OTP, username or MFA signin.
func (e Evaluator) EvaluatePhoneSigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateSigninWithCaptcha(ctx, request, flow, phonePasswordSigninCaptchaAction, read)
}

// EvaluateUsernameSigninWithCaptcha evaluates only explicitly selected,
// non-issuing identity.username.signin. flow must bind the complete trusted
// anonymous pre-auth context, and read must resolve authenticated opaque use
// for that exact flow and consuming command. The reader receives a bounded
// context, must obey cancellation, own cleanup and be safe for concurrent calls.
// Missing, mismatched, unavailable, panicking or expired evidence fails closed
// without consulting a generic CAPTCHA source or renewing original validity.
// Existing username policy, counter scopes, mandatory signals and audit remain.
// This prepares admission only; credential comparison, current durable
// authority, one-use reservation and atomic finalization remain with the native
// command. It does not cover email, phone, signup, rename or MFA operations.
func (e Evaluator) EvaluateUsernameSigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateSigninWithCaptcha(ctx, request, flow, usernamePasswordSigninCaptchaAction, read)
}

func (e Evaluator) evaluateSigninWithCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, operation Action, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateFlowCaptcha(ctx, request, flow, operation, request.Context.Attempt, read)
}

// consumer is the command that consumes the use; signin profiles use their
// attempt. OTP send keeps one consumer across per-attempt velocity scopes.
func (e Evaluator) evaluateFlowCaptcha(ctx context.Context, request EvaluateRequest, flow FlowContext, operation Action, consumer string, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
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
	if request.Context.Operation != operation || !e.state.policy.state.ownsAnonymousCaptcha(operation) {
		return evaluationFailure(ErrInvalidAction)
	}
	if flow.state == nil || read == nil {
		return evaluationFailure(ErrInvalidContext)
	}
	want := flow.state.input
	if want.Kind != FlowPreAuth || want.Subject != "" || want.AnonymousFlow == "" || want.Tenant != request.Context.Tenant || want.Operation != request.Context.Operation {
		return evaluationFailure(ErrInvalidContext)
	}
	return e.evaluateAnonymousCaptchaFor(ctx, request, operation, consumer, func(call context.Context, scope Context) (CaptchaEvidenceUse, error) {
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
