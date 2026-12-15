package anonymouspostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SigninCaptchaConfig explicitly selects one verifier for anonymous signin.
// Repository must retain original issuance custody and have the existing risk
// evidence/use histories installed. Issuer.Executor is supplied by the service.
// ConfigurationID versions verifier and clock semantics; borrowed callbacks must
// honor cancellation and be concurrency-safe. No HTTP or upgrade is selected.
type SigninCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpg.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

func (SigninCaptchaConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("anonymouspostgres.SigninCaptchaConfig(redacted)"))
}
func (SigninCaptchaConfig) MarshalJSON() ([]byte, error) { return nil, anonymous.ErrDisclosure }
func (SigninCaptchaConfig) MarshalText() ([]byte, error) { return nil, anonymous.ErrDisclosure }
func (SigninCaptchaConfig) LogValue() slog.Value {
	return slog.StringValue("anonymouspostgres.SigninCaptchaConfig(redacted)")
}

var _ anonymous.CaptchaSigninIssuer = (*SigninService)(nil)

// NewSigninServiceWithCaptcha selects native one-use evidence for anonymous
// cookie signin. Use a risk policy with WithAnonymousSigninCaptcha selected.
// Ordinary Signin fails closed; use SigninWithCaptcha for original execution.
// Original encrypted preparation, pre-auth possession, guest/session effects
// and metadata-only RecoverSignin retain their existing owners and lifetime.
func NewSigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, keys *keyring.Provider, captcha SigninCaptchaConfig) (*SigninService, error) {
	if !signinText(captcha.ConfigurationID, 128) || captcha.Repository == nil || captcha.Issuer.Executor != nil || captcha.Issuer.Verify == nil || captcha.Issuer.Clock == nil {
		return nil, anonymous.ErrInvalidInput
	}
	if !slices.Contains(captcha.Repository.FeatureOperations(), riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow)) {
		return nil, anonymous.ErrInvalidInput
	}
	if _, err := risk.NewCaptchaEvidenceCustody(captcha.Issuer); err != nil {
		return nil, anonymous.ErrInvalidInput
	}
	captcha.Issuer.Hostnames = slices.Clone(captcha.Issuer.Hostnames)
	captcha.Issuer.Origins = slices.Clone(captcha.Issuer.Origins)
	captcha.Issuer.Keys = slices.Clone(captcha.Issuer.Keys)
	if captcha.Issuer.ScoreThreshold != nil {
		threshold := *captcha.Issuer.ScoreThreshold
		captcha.Issuer.ScoreThreshold = &threshold
	}
	s, err := NewSigninService(pool, c, keys)
	if err != nil {
		return nil, err
	}
	s.captcha = &captcha
	// Default profile bytes remain unchanged. The selected verifier semantics
	// form part of the existing encrypted input/output and retry-intent binding.
	profile := sha256.New()
	_, _ = profile.Write([]byte("identity-anonymous-signin-captcha-profile-v1\x00"))
	_, _ = profile.Write(s.profile[:])
	_, _ = profile.Write([]byte(captcha.ConfigurationID))
	s.profile = [32]byte(profile.Sum(nil))
	if _, _, err := s.coordinator(&signinPhase{service: s}); err != nil {
		return nil, anonymous.ErrInvalidInput
	}
	return s, nil
}

// SigninWithCaptcha borrows a bounded opaque provider response for this call.
// Its keyed digest joins the original request intent, never its raw bytes.
// Matching retries and recovery reuse original custody without provider work
// or another credential reveal. Failed/unknown outcomes disclose no secrets.
func (s *SigninService) SigninWithCaptcha(ctx context.Context, r anonymous.SigninRequest, token []byte) (anonymous.SigninResult, error) {
	if s == nil || s.captcha == nil || len(token) == 0 || len(token) > 8192 {
		return anonymous.SigninResult{}, anonymous.ErrInvalidInput
	}
	borrowed := slices.Clone(token)
	defer clear(borrowed)
	return s.signin(ctx, r, borrowed)
}

func (p *signinPhase) captchaFlow() (risk.FlowContextInput, error) {
	stored, err := storeSigninFlow(p.flow)
	b := p.input.Binding
	if err != nil || b.ValidateFor(creationOperation()) != nil || stored.BindingID != p.request.PreAuthID || string(stored.BindingID) != b.AnonymousFlowID || stored.Tenant != b.TenantID || stored.Action != b.OperationID {
		return risk.FlowContextInput{}, anonymous.ErrInvalidInput
	}
	frame, err := json.Marshal(struct {
		Binding identity.CommandBinding
		Flow    signinStoredFlow
		Profile [32]byte
	}{b, stored, p.service.profile})
	if err != nil {
		return risk.FlowContextInput{}, anonymous.ErrInvalidInput
	}
	defer clear(frame)
	key := p.service.config().IntentKey
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-anonymous-signin-captcha-flow-v1\x00"))
	_, _ = mac.Write(frame)
	return risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: b.AnonymousFlowID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(mac.Sum(nil))}, nil
}

func (p *signinPhase) evaluateRisk(ctx context.Context, request risk.EvaluateRequest) (risk.EvaluateResult, risk.CaptchaEvidenceUse, error) {
	evaluator := p.service.config().Risk.Evaluation
	var used risk.CaptchaEvidenceUse
	if p.service.captcha == nil {
		result, err := evaluator.Evaluate(ctx, request)
		return result, used, err
	}
	input, err := p.captchaFlow()
	if err != nil {
		return risk.EvaluateResult{}, used, err
	}
	flow, err := risk.NewFlowContext(input)
	if err != nil {
		return risk.EvaluateResult{}, used, err
	}
	result, err := evaluator.EvaluateAnonymousSigninWithCaptcha(ctx, request, flow, func(call context.Context, scope risk.Context) (risk.CaptchaEvidenceUse, error) {
		if scope.Tenant != request.Context.Tenant || scope.Operation != request.Context.Operation || scope.Attempt != request.Context.Attempt {
			return risk.CaptchaEvidenceUse{}, risk.ErrInvalidEvidenceRequest
		}
		var issueErr error
		used, issueErr = p.issueCaptchaUse(call, input, flow)
		return used, issueErr
	})
	return result, used, err
}

func (p *signinPhase) issueCaptchaUse(ctx context.Context, input risk.FlowContextInput, flow risk.FlowContext) (risk.CaptchaEvidenceUse, error) {
	var zero risk.CaptchaEvidenceUse
	b, c := p.input.Binding, p.service.config()
	id, err := kernel.AnonymousSigninCaptchaIssuanceID(b)
	if err != nil {
		return zero, err
	}
	caller := p.request.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(b.PolicyVersion)
	caller.Request.Action = authorization.Action(riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return zero, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return zero, err
	}
	selected := p.service.captcha
	executor, err := riskpg.NewCaptchaExecutor(riskpg.CaptchaExecutorConfig{Executor: riskpg.ExecutorConfig{Pool: p.service.pool, Repository: selected.Repository, Audit: audits, Lifecycle: lifecycle, Coordinator: c.Coordinator, Caller: caller, PolicyID: c.PolicyID, RetentionPolicyVersion: 1}, Flow: input})
	if err != nil {
		return zero, err
	}
	config := selected.Issuer
	config.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(config)
	if err != nil {
		return zero, err
	}
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(id), Flow: flow}, p.captchaToken)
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

type signinStoredCaptchaPlan kernel.CaptchaEvidencePlan

func (p *signinPhase) bindCaptcha(fields []identity.FeatureField, use risk.CaptchaEvidenceUse) ([]identity.FeatureField, *signinStoredCaptchaPlan, error) {
	if p.service.captcha == nil {
		return fields, nil, nil
	}
	original, _ := p.original.Feature()
	original.Fields = fields
	command, plan, err := riskpg.MapCaptchaUse(use, original)
	if err != nil {
		return nil, nil, anonymous.ErrInvalidInput
	}
	if err := p.validateCaptchaCommand(command, &plan); err != nil {
		return nil, nil, err
	}
	f, _ := command.Feature()
	stored := signinStoredCaptchaPlan(plan)
	return f.Fields, &stored, nil
}

func (p *signinPhase) validateCaptchaCommand(command identity.Command, plan *kernel.CaptchaEvidencePlan) error {
	f, ok := command.Feature()
	if !ok || f.Operation != creationOperation() {
		return anonymous.ErrInvalidInput
	}
	if p.service.captcha == nil {
		if plan != nil {
			return anonymous.ErrInvalidInput
		}
		for _, field := range f.Fields {
			if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
				return anonymous.ErrInvalidInput
			}
		}
		return nil
	}
	want, err := kernel.AnonymousSigninCaptchaIssuanceID(f.Binding)
	if err != nil || plan == nil || plan.IssuanceCommandID != string(want) || p.service.captcha.Repository.ValidateCaptchaUseCommand(command, *plan) != nil {
		return anonymous.ErrInvalidInput
	}
	return nil
}
