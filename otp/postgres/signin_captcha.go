package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SigninCaptchaConfig explicitly selects anonymous email OTP CAPTCHA admission.
// Risk must select OTP signin CAPTCHA and own genuine counted/audited admission.
// Repository must retain matching issuance custody. Issuer.Executor must be nil;
// the native service supplies the sole coordinator executor. Borrowed callbacks
// must obey cancellation and be concurrency-safe; this configuration owns no IO.
type SigninCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpg.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
	Risk            risk.AuthenticationAdmissionCustodyConfig
}

func (SigninCaptchaConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.SigninCaptchaConfig(redacted)"))
}
func (SigninCaptchaConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }
func (SigninCaptchaConfig) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// NewSigninServiceWithCaptcha selects one-use CAPTCHA for anonymous email OTP
// signin only. Ordinary Signin fails closed; use SigninWithCaptcha. Recovery
// remains code/provider-free. Install risk CAPTCHA issuance/use histories too.
// This does not select HTTP or a named provider driver; phone signin uses
// NewPhoneSigninServiceWithCaptcha.
func NewSigninServiceWithCaptcha(sender *SendService, c SigninConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if captcha.ConfigurationID == "" || len(captcha.ConfigurationID) > 128 || captcha.Repository == nil || captcha.Issuer.Executor != nil {
		return nil, ErrInvalidConfiguration
	}
	if _, err := risk.NewCaptchaEvidenceCustody(captcha.Issuer); err != nil {
		return nil, ErrInvalidConfiguration
	}
	captcha.Issuer.Keys = slices.Clone(captcha.Issuer.Keys)
	captcha.Issuer.Hostnames = slices.Clone(captcha.Issuer.Hostnames)
	captcha.Issuer.Origins = slices.Clone(captcha.Issuer.Origins)
	if captcha.Issuer.ScoreThreshold != nil {
		score := *captcha.Issuer.ScoreThreshold
		captcha.Issuer.ScoreThreshold = &score
	}
	return newSigninService(sender, c, &captcha)
}

// SigninWithCaptcha borrows a bounded provider response for this submission.
// Native original-flow possession is checked before verification. OTP and
// CAPTCHA consumption commit atomically with the authenticated session result;
// errors never fall back to ordinary signin or repeat provider verification.
func (s *SigninService) SigninWithCaptcha(ctx context.Context, r otp.SigninRequest, token []byte) (otp.SigninResult, error) {
	if s == nil || s.captcha == nil || len(token) == 0 || len(token) > 8192 {
		return otp.SigninResult{}, ErrInvalidCommand
	}
	borrowed := slices.Clone(token)
	defer clear(borrowed)
	return s.signin(ctx, r, borrowed)
}

func (s *SigninService) withSigninAdmission(admission risk.AuthenticationAdmission, b identity.CommandBinding) (*SigninService, error) {
	invocation, err := newSigninService(s.sender, s.config, s.captcha)
	if err != nil {
		return nil, err
	}
	invocation.owner.signin.admission = admission
	invocation.owner.signin.admissionBinding = b
	return invocation, nil
}

func (s *SigninService) admitSigninCaptcha(ctx context.Context, r otp.SigninRequest, b identity.CommandBinding, native nativeFlow, token []byte) (risk.CaptchaEvidenceUse, risk.AuthenticationAdmission, error) {
	var empty risk.CaptchaEvidenceUse
	var denied risk.AuthenticationAdmission
	original, err := native.preauth.Bindings()
	if err != nil || b.UserID != "" || b.AnonymousFlowID != string(original.Binding.ID) || original.Binding.Intent.TenantID != b.TenantID || !validInitiationRisk(native.risk) {
		return empty, denied, ErrInvalidCommand
	}
	// Commit the original nonce and fresh consuming command without retaining
	// the cookie, OTP code, destination or provider response in CAPTCHA custody.
	label, evaluate := "identity-otp-signin-captcha-v1", s.captcha.Risk.Evaluation.EvaluateOTPSigninWithCaptcha
	if s.owner.signin.phone {
		// The SMS-code signin is its own selected risk action and custody.
		label, evaluate = "identity-phone-otp-signin-captcha-v1", s.captcha.Risk.Evaluation.EvaluatePhoneOTPSigninWithCaptcha
	}
	fingerprint := sha256.Sum256([]byte(label + "\x00" + s.captcha.ConfigurationID + "\x00" + string(b.CommandID) + "\x00" + string(original.Binding.Intent.Nonce[:])))
	input := risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: string(r.SendCommandID), RequestFingerprint: base64.RawURLEncoding.EncodeToString(fingerprint[:])}
	flow, err := risk.NewFlowContext(input)
	if err != nil {
		return empty, denied, err
	}
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	subject := risk.Subject{Network: native.risk.network, Device: native.risk.device, IdentifierDigest: native.risk.identifierDigest}
	var use risk.CaptchaEvidenceUse
	result, err := evaluate(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing, Subject: subject, Attribution: &risk.DecisionAttribution{CommandID: b.CommandID, CorrelationID: b.CommandID, Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, Subject: identity.SecurityAuthenticationAttempt, SubjectID: string(b.CommandID)}}, flow, func(call context.Context, c risk.Context) (risk.CaptchaEvidenceUse, error) {
		if c.Tenant != scope.Tenant || c.Operation != scope.Operation || c.Attempt != scope.Attempt {
			return empty, ErrInvalidCommand
		}
		var e error
		use, e = s.issueSigninCaptcha(call, r.Caller, b, input, flow, token)
		return use, e
	})
	if err != nil {
		return empty, denied, err
	}
	admission, err := s.admissionCustody.Prepare(ctx, result, scope, subject)
	if err != nil {
		return empty, denied, err
	}
	return use, admission, nil
}

func (s *SigninService) issueSigninCaptcha(ctx context.Context, caller authorization.DecisionContext, b identity.CommandBinding, input risk.FlowContextInput, flow risk.FlowContext, token []byte) (risk.CaptchaEvidenceUse, error) {
	caller = caller.Clone()
	// OTP retains its original code-policy revision. CAPTCHA issuance is a
	// distinct operation governed by the current coordinator admission policy.
	caller.PolicyRevision = authorization.Revision(s.policy.PolicyVersion)
	caller.Request.Action = authorization.Action(riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	executor, err := riskpg.NewCaptchaExecutor(riskpg.CaptchaExecutorConfig{Executor: riskpg.ExecutorConfig{Pool: s.sender.pool, Repository: s.captcha.Repository, Audit: audits, Lifecycle: lifecycle, Coordinator: s.config.Coordinator, Caller: caller, PolicyID: b.PolicyID, RetentionPolicyVersion: 1}, Flow: input})
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	config := s.captcha.Issuer
	config.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(config)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	id, err := identity.NewCommandID()
	if err != nil || id == b.CommandID {
		return risk.CaptchaEvidenceUse{}, ErrUnavailable
	}
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(id), Flow: flow}, token)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	issued, err := issuer.Issue(ctx, intent, token)
	if err != nil || issued.Outcome != risk.EvidenceCommitted {
		return risk.CaptchaEvidenceUse{}, ErrUnavailable
	}
	return issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: flow, Reference: issued.Evidence.Reference})
}

func (p *Contributor) validateSigninCaptcha(command identity.Command, plan kernel.CommandPlan) error {
	spec, _ := command.Feature()
	if p.signin.captcha == nil {
		if plan.CaptchaEvidence != nil {
			return ErrInvalidCommand
		}
		for _, field := range spec.Fields {
			if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
				return ErrInvalidCommand
			}
		}
		return nil
	}
	if spec.Operation.SubjectRequirement != identity.FeatureSubjectAnonymousFlow || plan.CaptchaEvidence == nil {
		return ErrInvalidCommand
	}
	return p.signin.captcha.ValidateCaptchaUseCommand(command, *plan.CaptchaEvidence)
}

func (p *Contributor) checkSigninCaptchaAdmission(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.signin.captcha == nil {
		return nil
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != p.signin.admissionBinding {
		return ErrInvalidCommand
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.signin.admission.CheckAt(ctx, now.UTC())
}
