package magiclinkpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Only the acknowledged original request generation may invoke provider work.
// The risk owner's executor retains original issuance/replay custody; this
// workflow opens no independent journal and never retries provider verification.
func (p *requestPhase) issueCaptchaUse(ctx context.Context, attempt identity.CommandID, verdict *requestCaptchaVerdict) (risk.CaptchaEvidenceUse, error) {
	var zero risk.CaptchaEvidenceUse
	spec, ok := p.original.Feature()
	if !ok || p.service.captcha == nil || spec.Operation != kernel.MagicLinkRequestCaptchaOperation() || p.captchaIntent == ([32]byte{}) || attempt == spec.Binding.CommandID {
		return zero, invalid()
	}
	b := spec.Binding
	// The attempt's fresh issuance: a same-key retry with a corrected token
	// never conflicts with a rejected attempt.
	command := attempt
	flowInput := risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: b.AnonymousFlowID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(p.captchaIntent[:])}
	flow, err := risk.NewFlowContext(flowInput)
	if err != nil {
		return zero, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return zero, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return zero, err
	}
	caller := p.request.Caller.Clone()
	if caller.Validate() != nil || uint64(caller.PolicyRevision) != b.PolicyVersion || string(caller.Request.Tenant) != string(b.TenantID) || string(caller.Request.Subject.ID) != string(b.ActorID) || caller.Request.Subject.Kind != b.ActorKind || string(caller.Request.Action) != b.OperationID || caller.Request.Resource.Type != "identity.request-admission" || string(caller.Request.Resource.ID) != b.OperationID {
		return zero, invalid()
	}
	caller.Request.Action = authorization.Action(riskpostgres.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	c := p.service.config()
	selected := p.service.captcha
	executor, err := riskpostgres.NewCaptchaExecutor(riskpostgres.CaptchaExecutorConfig{Executor: riskpostgres.ExecutorConfig{Pool: p.service.pool, Repository: selected.Repository, Audit: audits, Lifecycle: lifecycle, Coordinator: c.Coordinator, Caller: caller, PolicyID: c.PolicyID, RetentionPolicyVersion: 1}, Flow: flowInput})
	if err != nil {
		return zero, err
	}
	issuerConfig := selected.Issuer
	issuerConfig.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(issuerConfig)
	if err != nil {
		return zero, err
	}
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(command), Flow: flow}, p.captchaToken)
	if err != nil {
		return zero, err
	}
	// The issuer reports every post-verification denial with its provider
	// observation and cause, for callback and secret verifiers alike.
	observed := false
	issued, err := issuer.IssueObserving(ctx, intent, p.captchaToken, func(o risk.CaptchaObservation, cause error) {
		observed = true
		if captchaOutage(o, cause) {
			verdict.outage = true
		} else {
			verdict.rejected = true
		}
	})
	switch {
	case captchaIssueOutage(ctx, issued, err):
		verdict.outage = true
		return zero, risk.ErrEvidenceUnavailable
	case issued.Outcome == risk.EvidenceDenied:
		// A denial before verification (a replayed response) is definite too.
		verdict.rejected = verdict.rejected || !observed
		return zero, risk.ErrEvidenceUnavailable
	case err != nil || issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference == (risk.CaptchaEvidenceRef{}):
		verdict.unknown = true
		return zero, risk.ErrEvidenceUnavailable
	}
	return issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: flow, Reference: issued.Evidence.Reference})
}

type storedRequestCaptchaPlan kernel.CaptchaEvidencePlan

// Token-free signed custody lives only inside original encrypted preparation.
// Restore authenticates it through the risk owner, never as caller assertions.
type requestCaptchaCheckpoint struct {
	Plan   storedRequestCaptchaPlan
	Fields []identity.FeatureField
}

func (p *requestPhase) prepareCaptchaCheckpoint(use risk.CaptchaEvidenceUse) (*requestCaptchaCheckpoint, error) {
	spec, ok := p.original.Feature()
	if !ok || spec.Operation != kernel.MagicLinkRequestCaptchaOperation() {
		return nil, invalid()
	}
	mapped, plan, err := riskpostgres.MapCaptchaUse(use, spec)
	if err != nil || p.service.captcha.Repository.ValidateCaptchaUseCommand(mapped, plan) != nil {
		return nil, invalid()
	}
	if plan.IssuanceCommandID == string(spec.Binding.CommandID) {
		return nil, invalid()
	}
	generated, ok := mapped.Feature()
	if !ok {
		return nil, invalid()
	}
	checkpoint := &requestCaptchaCheckpoint{Plan: storedRequestCaptchaPlan(plan)}
	for _, field := range generated.Fields {
		if strings.HasPrefix(field.Name, "captcha.") {
			checkpoint.Fields = append(checkpoint.Fields, field)
		}
	}
	return checkpoint, nil
}

func (p *requestPhase) restoreCaptchaCheckpoint(checkpoint *requestCaptchaCheckpoint) (identity.Command, *kernel.CaptchaEvidencePlan, error) {
	if p.service.captcha == nil {
		if checkpoint != nil {
			return identity.Command{}, nil, invalid()
		}
		return p.original, nil, nil
	}
	spec, ok := p.original.Feature()
	if !ok || checkpoint == nil || len(checkpoint.Fields) == 0 || len(checkpoint.Fields)+len(spec.Fields) > 128 {
		return identity.Command{}, nil, invalid()
	}
	if checkpoint.Plan.IssuanceCommandID == string(spec.Binding.CommandID) {
		return identity.Command{}, nil, invalid()
	}
	for _, field := range checkpoint.Fields {
		if !strings.HasPrefix(field.Name, "captcha.") {
			return identity.Command{}, nil, invalid()
		}
	}
	spec.Fields = append(spec.Fields, checkpoint.Fields...)
	command, err := identity.NewFeatureCommand(spec)
	plan := kernel.CaptchaEvidencePlan(checkpoint.Plan)
	if err != nil || p.service.captcha.Repository.ValidateCaptchaUseCommand(command, plan) != nil {
		return identity.Command{}, nil, invalid()
	}
	return command, &plan, nil
}

// What one issuance attempt observed. Only a provider answer with a definite
// non-solved outcome is a rejection; errors and transient outcomes are outages.
type requestCaptchaVerdict struct{ rejected, outage, unknown bool }

func (v *requestCaptchaVerdict) classify(err error) error {
	switch {
	case v.rejected && !v.outage:
		// Definite and pre-start: the kernel releases this attempt's lease.
		return kernel.PreparationRefusedError{}
	case v.rejected || v.outage || v.unknown:
		return identity.UnavailableError{}
	default:
		return err
	}
}

func captchaOutage(o risk.CaptchaObservation, err error) bool {
	return risk.CaptchaDenialOutage(o, err)
}

// ReleasesRefusedPreparation opts only the selected CAPTCHA request into
// releasing an unstarted lease after a definite CAPTCHA refusal.
func (p *requestPhase) ReleasesRefusedPreparation(op identity.FeatureOperation) bool {
	return p != nil && p.service != nil && p.service.captcha != nil && op == kernel.MagicLinkRequestCaptchaOperation()
}

// The retained admission is authenticated against its own attempt: the
// signed issuance identity of the checkpoint, never another attempt's scope.
func (p *requestPhase) retainedRiskScope(checkpoint *requestCaptchaCheckpoint) (risk.Context, error) {
	spec, _ := p.original.Feature()
	b := spec.Binding
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	if p.service.captcha == nil {
		if checkpoint != nil {
			return risk.Context{}, invalid()
		}
		return scope, nil
	}
	if checkpoint == nil {
		return risk.Context{}, invalid()
	}
	attempt, err := identity.ParseCommandID(checkpoint.Plan.IssuanceCommandID)
	if err != nil || attempt == b.CommandID {
		return risk.Context{}, invalid()
	}
	scope.Attempt = string(attempt)
	return scope, nil
}

// CaptchaRejected reports whether err is this service's definite provider
// rejection: nothing committed and the idempotency key is admitted again at
// once, so the client may retry it with a new provider response.
func (s *RequestService) CaptchaRejected(err error) bool {
	var refused kernel.PreparationRefusedError
	return s != nil && s.captcha != nil && errors.As(err, &refused)
}

var _ kernel.FeatureAdmissionReleaseContributor = (*requestPhase)(nil)

// captchaIssueOutage reports a failed or cancelled CAPTCHA issuance as an
// outage. A committed issuance is checked first: its evidence exists and is
// carried into use instead of being orphaned by a late caller cause.
func captchaIssueOutage(ctx context.Context, issued risk.CaptchaEvidenceResult, err error) bool {
	if issued.Outcome == risk.EvidenceCommitted && err == nil {
		return false
	}
	return failureCause(ctx, err) != nil
}
