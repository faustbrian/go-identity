package risk

import "context"

// NewCaptchaEvidenceExecutionWithOriginal is the committed executor outcome
// that retains the exact signed verifier input. The issue must produce the
// original record at its recorded issuance time. The pair authenticates the
// retained bytes, not the existence or current state of a database row; the
// trusted executor must check those before returning it. The original is never
// included in Issue or Recover's response. Existing executors can still return
// legacy outcomes without the original, which cannot prepare new use.
func NewCaptchaEvidenceExecutionWithOriginal(intent CaptchaEvidenceIntent, record CaptchaEvidenceRecord, original CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
	if intent.state == nil || intent.state.request.Flow.state == nil || original.state == nil {
		return CaptchaEvidenceExecution{}, ErrInvalidEvidenceExecution
	}
	prepared := original.Prepared()
	if prepared.Binding.CommandID != intent.state.request.CommandID || prepared.Binding.Replay.Flow != intent.state.request.Flow.state.input {
		return CaptchaEvidenceExecution{}, ErrInvalidEvidenceExecution
	}
	materialized, err := original.Materialize(record.IssuedAt)
	if err != nil || materialized != record {
		return CaptchaEvidenceExecution{}, ErrInvalidEvidenceExecution
	}
	execution, err := NewCaptchaEvidenceExecution(intent, EvidenceCommitted, record)
	if err != nil {
		return CaptchaEvidenceExecution{}, err
	}
	execution.state.original = original
	return execution, nil
}

// PrepareUse resolves the exact committed original through the selected
// executor, then prepares opaque use for a distinct trusted consuming command.
// It takes only the retained issuance intent and a matching bearer; neither
// native records nor signed original verifier input leave the executor/issuer.
// Missing original custody, ambiguity and expired evidence never issue or call
// a provider. One bounded context covers the read and local authentication. A
// successful result still requires reserve, apply and finalization by the sole
// durable coordinator in the consumer's protected transaction.
func (s CaptchaEvidenceIssuer) PrepareUse(ctx context.Context, intent CaptchaEvidenceIntent, consuming CaptchaEvidenceUseRequest) (use CaptchaEvidenceUse, err error) {
	defer func() {
		if recover() != nil {
			use, err = CaptchaEvidenceUse{}, ErrEvidenceUnavailable
			if ctx != nil && ctx.Err() != nil {
				err = ctx.Err()
			}
		}
	}()
	if ctx == nil || s.state == nil || intent.state == nil || intent.state.owner != s.state || intent.state.request.Flow.state == nil {
		return CaptchaEvidenceUse{}, ErrInvalidEvidenceRequest
	}
	if err := ctx.Err(); err != nil {
		return CaptchaEvidenceUse{}, err
	}
	flow := intent.state.request.Flow.state.input
	if consuming.Flow.state == nil || consuming.Flow.state.input != flow || !validEvidenceCommandID(consuming.CommandID) ||
		consuming.CommandID == intent.state.request.CommandID || !scopeID(consuming.Actor) || flow.Kind == FlowAdministrator && consuming.Actor != flow.Actor {
		return CaptchaEvidenceUse{}, ErrInvalidEvidenceExecution
	}
	if _, err := ParseCaptchaEvidenceRef(consuming.Reference.value); err != nil {
		return CaptchaEvidenceUse{}, ErrInvalidEvidenceExecution
	}
	config := s.state.config
	start := config.Clock()
	if !validTime(start) {
		return CaptchaEvidenceUse{}, ErrInvalidContext
	}
	bounded, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	resolved, resolveErr := config.Executor.Resolve(bounded, intent)
	if err := bounded.Err(); err != nil {
		return CaptchaEvidenceUse{}, err
	}
	afterResolve := config.Clock()
	if resolveErr != nil || evaluationTime(afterResolve, start, start, config.Timeout) != nil {
		return CaptchaEvidenceUse{}, ErrEvidenceUnavailable
	}
	if resolved.state == nil || resolved.state.intent.state != intent.state {
		return CaptchaEvidenceUse{}, ErrInvalidEvidenceExecution
	}
	if resolved.state.outcome != EvidenceCommitted || resolved.state.original.state == nil {
		return CaptchaEvidenceUse{}, ErrEvidenceUnavailable
	}
	use, err = s.PrecheckUse(bounded, resolved.state.original, consuming, resolved.state.record)
	if err != nil {
		return CaptchaEvidenceUse{}, err
	}
	finish := config.Clock()
	if err := bounded.Err(); err != nil {
		return CaptchaEvidenceUse{}, err
	}
	if evaluationTime(finish, afterResolve, start, config.Timeout) != nil || use.state.prepared.CheckedAt.Before(afterResolve) || use.Validate(consuming, finish) != nil {
		return CaptchaEvidenceUse{}, ErrEvidenceUnavailable
	}
	return use, nil
}
