package risk

import (
	"context"
	"slices"
)

// EvaluateSignupWithCaptcha evaluates only the canonical non-issuing password
// signup using opaque, authenticated CAPTCHA use in the policy's mandatory
// captcha source slot. The trusted reader must resolve use for Context.Attempt
// as the consuming command, the exact tenant and operation, and an anonymous
// pre-auth flow. It receives the existing source's bounded context and must be
// safe for concurrent calls. Errors, panic, unavailable or late use never fall
// back to the configured captcha reader. Other sources, counters and required
// audit retain Evaluate's ordering and failure policy. Original signed evidence
// dates are never renewed. This prepares a decision only: durable reservation,
// current authority and protected command finalization remain separate.
func (e Evaluator) EvaluateSignupWithCaptcha(ctx context.Context, request EvaluateRequest, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateAnonymousCaptcha(ctx, request, passwordSignupCaptchaAction, read)
}

// EvaluateUsernameSignupWithCaptcha evaluates the explicitly selected
// non-issuing username signup. The trusted reader must supply authenticated
// use for the exact original pre-auth flow and consuming command. Unavailable
// evidence does not fall back or permit effectful registration. Durable use
// reservation and finalization remain with the native command.
func (e Evaluator) EvaluateUsernameSignupWithCaptcha(ctx context.Context, request EvaluateRequest, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateAnonymousCaptcha(ctx, request, usernameSignupCaptchaAction, read)
}

// EvaluateResetRequestWithCaptcha evaluates the explicitly selected non-issuing
// email reset initiation using the exact command's bounded anonymous CAPTCHA
// use. Unavailable, stale or unrelated use never falls back to a generic source.
// A decision does not consume evidence or authorize reset issuance: the native
// command must reserve and finalize it under current authority.
func (e Evaluator) EvaluateResetRequestWithCaptcha(ctx context.Context, request EvaluateRequest, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateAnonymousCaptcha(ctx, request, passwordResetRequestCaptchaAction, read)
}

func (e Evaluator) evaluateAnonymousCaptcha(ctx context.Context, request EvaluateRequest, operation Action, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
	return e.evaluateAnonymousCaptchaFor(ctx, request, operation, request.Context.Attempt, read)
}

func (e Evaluator) evaluateAnonymousCaptchaFor(ctx context.Context, request EvaluateRequest, operation Action, consumer string, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (EvaluateResult, error) {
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
	if request.Context.Operation != operation || operation != passwordSignupCaptchaAction && !e.state.policy.state.ownsAnonymousCaptcha(operation) {
		return evaluationFailure(ErrInvalidAction)
	}
	admission, err := e.state.policy.Admit(request.Context.Operation)
	if err != nil {
		return evaluationFailure(err)
	}
	if admission.Preflight != "" || !slices.Contains(admission.Profile.RequiredSignals, "captcha") {
		return evaluationFailure(ErrInvalidAction)
	}
	if read == nil {
		return evaluationFailure(ErrInvalidContext)
	}
	return e.evaluateWithScopedCaptcha(ctx, request, false, read, consumer)
}

func readScopedCaptchaUse(ctx context.Context, c Context, read func(context.Context, Context) (CaptchaEvidenceUse, error)) (use CaptchaEvidenceUse, err error) {
	defer func() {
		if recover() != nil {
			use, err = CaptchaEvidenceUse{}, ErrEvidenceUnavailable
		}
	}()
	return read(ctx, c)
}

func scopedCaptchaSignal(use CaptchaEvidenceUse, c Context, policyVersion uint64, consumer string) (Signal, error) {
	if use.state == nil {
		return Signal{}, ErrInvalidSignal
	}
	p := use.state.prepared
	flow := p.Original.Binding.Replay.Flow
	if flow.Tenant != c.Tenant || flow.Operation != c.Operation || consumer == "" || p.ConsumerCommandID != consumer || p.Original.Binding.PolicyVersion != policyVersion {
		return Signal{}, ErrInvalidSignal
	}
	if flow.Kind != FlowPreAuth || flow.Subject != "" || flow.AnonymousFlow == "" {
		return Signal{}, ErrInvalidSignal
	}
	// Only the core's authenticated opaque-use construction can supply this
	// state. Recheck its exact retained request and exclusive original interval;
	// a callback's newer observation must not renew signed issuance custody.
	if use.Validate(use.state.request, c.Now) != nil {
		return Signal{}, ErrInvalidSignal
	}
	return Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "captcha", State: SignalClean, Trust: ServerVerified, ObservedAt: p.Original.PreparedAt, ExpiresAt: p.ExpiresAt}, nil
}
