package magiclinkpostgres

import (
	"context"
	"encoding/base64"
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
func (p *requestPhase) issueCaptchaUse(ctx context.Context, scope risk.Context) (risk.CaptchaEvidenceUse, error) {
	var zero risk.CaptchaEvidenceUse
	spec, ok := p.original.Feature()
	if !ok || p.service.captcha == nil || spec.Operation != kernel.MagicLinkRequestCaptchaOperation() || p.captchaIntent == ([32]byte{}) || scope.Attempt != string(spec.Binding.CommandID) || scope.Tenant != string(spec.Binding.TenantID) || scope.Operation != risk.Action(spec.Binding.OperationID) {
		return zero, invalid()
	}
	b := spec.Binding
	command, err := kernel.MagicLinkRequestCaptchaIssuanceID(b)
	if err != nil {
		return zero, err
	}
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
	issued, err := issuer.Issue(ctx, intent, p.captchaToken)
	if err != nil {
		return zero, err
	}
	if issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference == (risk.CaptchaEvidenceRef{}) {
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
	want, err := kernel.MagicLinkRequestCaptchaIssuanceID(spec.Binding)
	if err != nil || string(want) != plan.IssuanceCommandID {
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
	want, err := kernel.MagicLinkRequestCaptchaIssuanceID(spec.Binding)
	if err != nil || string(want) != checkpoint.Plan.IssuanceCommandID {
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
