package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"slices"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SigninCaptchaConfig selects one verifier for an explicit password-cookie
// signin profile.
// The repository must retain the matching original issuance custody. The
// service supplies Issuer.Executor. ConfigurationID versions the borrowed
// verifier and clock; callbacks must honor cancellation and be concurrency-safe.
type SigninCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpg.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

func (SigninCaptchaConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.SigninCaptchaConfig(redacted)")
}

func (SigninCaptchaConfig) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

func (SigninCaptchaConfig) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// NewSigninServiceWithCaptcha selects native one-use CAPTCHA for email/password
// browser signin. Install the existing risk evidence and consuming-custody
// histories. Ordinary Signin fails closed on this service. RecoverSignin stays
// password- and provider-free. Phone, username, bearer and MFA are not selected.
func NewSigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if c.Transport != password.CookieSignin || c.Username != nil || c.Phone != nil {
		return nil, password.ErrPasswordWork
	}
	return newSigninServiceWithCaptcha(pool, c, captcha)
}

// NewPhoneSigninServiceWithCaptcha selects native one-use CAPTCHA for
// verified-phone/password cookie signin. Supply the phone number policy and
// select phone/password CAPTCHA in Risk. Install the existing risk evidence,
// use-custody and phone signin histories. Ordinary Signin fails closed on this
// service; RecoverSignin stays password- and provider-free. It selects no
// username, bearer, MFA continuation or HTTP.
func NewPhoneSigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if c.Transport != password.CookieSignin || c.Username != nil || c.Phone == nil {
		return nil, password.ErrPasswordWork
	}
	return newSigninServiceWithCaptcha(pool, c, captcha)
}

// NewUsernameSigninServiceWithCaptcha selects native one-use CAPTCHA for
// username/password cookie signin. Supply the username policy, select username
// CAPTCHA in Risk, and install the existing username signin and evidence
// histories. Ordinary Signin fails closed; RecoverSignin needs no password or
// provider response. This selects no phone, bearer, MFA continuation or HTTP.
func NewUsernameSigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if c.Transport != password.CookieSignin || c.Username == nil || c.Phone != nil {
		return nil, password.ErrPasswordWork
	}
	return newSigninServiceWithCaptcha(pool, c, captcha)
}

func newSigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	s, err := newSigninService(pool, c, nil)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewMFASigninServiceWithCaptcha selects native one-use CAPTCHA for
// email/password cookie signin followed by MFA, as NewMFASigninService. The
// provider response is verified before password comparison. A known-empty
// account consumes the CAPTCHA use in its session Work; an enrolled account
// consumes it in the challenge Work that mints the continuation, and
// completion asks for no CAPTCHA. Ordinary Signin fails closed.
func NewMFASigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if c.Transport != password.CookieSignin {
		return nil, password.ErrPasswordWork
	}
	s, err := NewMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewUsernameMFASigninServiceWithCaptcha is NewMFASigninServiceWithCaptcha for
// the username/password profile of NewUsernameMFASigninService.
func NewUsernameMFASigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if c.Transport != password.CookieSignin {
		return nil, password.ErrPasswordWork
	}
	s, err := NewUsernameMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewPhoneMFASigninServiceWithCaptcha is NewMFASigninServiceWithCaptcha for
// the verified-phone/password profile of NewPhoneMFASigninService.
func NewPhoneMFASigninServiceWithCaptcha(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, captcha SigninCaptchaConfig) (*SigninService, error) {
	if c.Transport != password.CookieSignin {
		return nil, password.ErrPasswordWork
	}
	s, err := NewPhoneMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewSigninServiceWithCaptchaAndLastLoginMethod is NewSigninServiceWithCaptcha
// that also records the advisory last-login method of each fresh session, as
// NewSigninServiceWithLastLoginMethod does. CAPTCHA is verified before the
// comparison; the method is written only with a committed session.
func NewSigninServiceWithCaptchaAndLastLoginMethod(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig, policy session.LastLoginMethodPolicy) (*SigninService, error) {
	s, err := NewSigninServiceWithLastLoginMethod(pool, c, policy)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewMFASigninServiceWithCaptchaAndLastLoginMethod is
// NewMFASigninServiceWithCaptcha that also records the last-login method, as
// NewMFASigninServiceWithLastLoginMethod does. The challenge consumes the
// CAPTCHA use; the method is written by the completed session.
func NewMFASigninServiceWithCaptchaAndLastLoginMethod(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, captcha SigninCaptchaConfig, policy session.LastLoginMethodPolicy) (*SigninService, error) {
	s, err := NewMFASigninServiceWithLastLoginMethod(pool, c, m, policy)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewUsernameSigninServiceWithCaptchaAndLastLoginMethod is
// NewUsernameSigninServiceWithCaptcha that also records method, as
// NewUsernameSigninServiceWithLastLoginMethod does.
func NewUsernameSigninServiceWithCaptchaAndLastLoginMethod(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	s, err := NewUsernameSigninServiceWithLastLoginMethod(pool, c, policy, method)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewPhoneSigninServiceWithCaptchaAndLastLoginMethod is
// NewPhoneSigninServiceWithCaptcha that also records method, as
// NewPhoneSigninServiceWithLastLoginMethod does.
func NewPhoneSigninServiceWithCaptchaAndLastLoginMethod(pool *database.Pool, c SigninConfig, captcha SigninCaptchaConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	s, err := NewPhoneSigninServiceWithLastLoginMethod(pool, c, policy, method)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewUsernameMFASigninServiceWithCaptchaAndLastLoginMethod is
// NewUsernameMFASigninServiceWithCaptcha that also records method for
// known-empty sessions. The challenge consumes the CAPTCHA use.
func NewUsernameMFASigninServiceWithCaptchaAndLastLoginMethod(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, captcha SigninCaptchaConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	s, err := NewUsernameMFASigninServiceWithLastLoginMethod(pool, c, m, policy, method)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// NewPhoneMFASigninServiceWithCaptchaAndLastLoginMethod is
// NewUsernameMFASigninServiceWithCaptchaAndLastLoginMethod for the
// verified-phone profile.
func NewPhoneMFASigninServiceWithCaptchaAndLastLoginMethod(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, captcha SigninCaptchaConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	s, err := NewPhoneMFASigninServiceWithLastLoginMethod(pool, c, m, policy, method)
	if err != nil {
		return nil, err
	}
	return attachSigninCaptcha(s, captcha)
}

// attachSigninCaptcha freezes the CAPTCHA configuration onto a composed
// service and proves both the session and, with MFA, the challenge
// coordinators accept its risk participant.
func attachSigninCaptcha(s *SigninService, captcha SigninCaptchaConfig) (*SigninService, error) {
	frozen, err := freezeSignupCaptcha((*SignupCaptchaConfig)(&captcha))
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	s.captcha = (*SigninCaptchaConfig)(frozen)
	if _, _, err := s.coordinator(&signinPhase{operation: s.operation()}); err != nil {
		return nil, password.ErrPasswordWork
	}
	if s.mfa != nil {
		if _, _, err := s.mfaCoordinator(&signinMFAChallengePhase{service: s}); err != nil {
			return nil, password.ErrPasswordWork
		}
	}
	return s, nil
}

// SigninWithCaptcha verifies a borrowed provider response for this original
// pre-auth flow before password comparison. On success the same protected Work
// owns CAPTCHA consumption and session issuance. The call accepts no retry key;
// use RecoverSignin for an ambiguous outcome without submitting secrets again.
func (s *SigninService) SigninWithCaptcha(ctx context.Context, r password.SigninRequest, token []byte) (password.SigninResult, error) {
	if s == nil || s.captcha == nil || len(token) == 0 || len(token) > 8192 {
		return password.SigninResult{}, password.ErrPasswordWork
	}
	borrowed := slices.Clone(token)
	defer clear(borrowed)
	return s.signin(ctx, r, borrowed)
}

func (s *SigninService) evaluateSigninRisk(ctx context.Context, r password.SigninRequest, b identity.CommandBinding, flow session.PreAuthTransaction, request risk.EvaluateRequest, token []byte) (risk.EvaluateResult, risk.CaptchaEvidenceUse, error) {
	if s.captcha == nil {
		result, err := s.c.Risk.Evaluation.Evaluate(ctx, request)
		return result, risk.CaptchaEvidenceUse{}, err
	}
	var zero risk.CaptchaEvidenceUse
	input, err := s.signinCaptchaFlow(b, flow)
	if err != nil {
		return risk.EvaluateResult{}, zero, err
	}
	expected, err := risk.NewFlowContext(input)
	if err != nil {
		return risk.EvaluateResult{}, zero, err
	}
	var used risk.CaptchaEvidenceUse
	evaluate := s.c.Risk.Evaluation.EvaluateSigninWithCaptcha
	switch {
	case s.c.Phone != nil:
		evaluate = s.c.Risk.Evaluation.EvaluatePhoneSigninWithCaptcha
	case s.c.Username != nil:
		evaluate = s.c.Risk.Evaluation.EvaluateUsernameSigninWithCaptcha
	}
	result, err := evaluate(ctx, request, expected, func(call context.Context, scope risk.Context) (risk.CaptchaEvidenceUse, error) {
		if scope.Tenant != string(b.TenantID) || scope.Operation != risk.Action(b.OperationID) || scope.Attempt != string(b.CommandID) {
			return zero, risk.ErrInvalidEvidenceRequest
		}
		var issueErr error
		used, issueErr = s.issueSigninCaptchaUse(call, r.Caller, b, input, expected, token)
		return used, issueErr
	})
	return result, used, err
}

func (s *SigninService) signinCaptchaFlow(b identity.CommandBinding, transaction session.PreAuthTransaction) (risk.FlowContextInput, error) {
	spec, err := transaction.Bindings()
	if err != nil || b.ValidateFor(s.operation()) != nil || string(spec.Binding.ID) != b.AnonymousFlowID || spec.Binding.Intent.TenantID != b.TenantID {
		return risk.FlowContextInput{}, risk.ErrInvalidEvidenceRequest
	}
	// The native flow already binds origin, callback, remember policy and its
	// lifetime. Commit the verified original nonce and this fresh attempt without
	// persisting a password, cookie, identifier or provider response.
	mac := hmac.New(sha256.New, s.c.IdentifierKey)
	_, _ = fmt.Fprintf(mac, "identity-password-signin-captcha-v1\x00%s\x00%s\x00%s\x00%s\x00%d\x00", s.captcha.ConfigurationID, b.TenantID, b.AnonymousFlowID, b.CommandID, spec.Version)
	_, _ = mac.Write(spec.Binding.Intent.Nonce[:])
	if s.c.Phone != nil {
		identifier := spec.Binding.Intent.IdentifierBinding
		if identifier == ([32]byte{}) {
			return risk.FlowContextInput{}, risk.ErrInvalidEvidenceRequest
		}
		_, _ = mac.Write(identifier[:])
	}
	return risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: b.AnonymousFlowID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(mac.Sum(nil))}, nil
}

func (s *SigninService) issueSigninCaptchaUse(ctx context.Context, authorizationContext authorization.DecisionContext, b identity.CommandBinding, input risk.FlowContextInput, flow risk.FlowContext, token []byte) (risk.CaptchaEvidenceUse, error) {
	var zero risk.CaptchaEvidenceUse
	caller := authorizationContext.Clone()
	request := caller.Request
	if caller.Validate() != nil || uint64(caller.PolicyRevision) != b.PolicyVersion || string(request.Tenant) != string(b.TenantID) || request.Subject.Kind != b.ActorKind || string(request.Subject.ID) != string(b.ActorID) || string(request.Action) != b.OperationID || request.Resource.Type != "identity.request-admission" || string(request.Resource.ID) != b.OperationID {
		return zero, password.ErrPasswordWork
	}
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
	executor, err := riskpg.NewCaptchaExecutor(riskpg.CaptchaExecutorConfig{Executor: riskpg.ExecutorConfig{Pool: s.pool, Repository: s.captcha.Repository, Audit: audits, Lifecycle: lifecycle, Coordinator: s.c.Coordinator, Caller: caller, PolicyID: s.c.PolicyID, RetentionPolicyVersion: 1}, Flow: input})
	if err != nil {
		return zero, err
	}
	config := s.captcha.Issuer
	config.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(config)
	if err != nil {
		return zero, err
	}
	issueID, err := identity.NewCommandID()
	if err != nil || issueID == b.CommandID {
		return zero, password.ErrPasswordWork
	}
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(issueID), Flow: flow}, token)
	if err != nil {
		return zero, err
	}
	issued, err := issuer.Issue(ctx, intent, token)
	if err != nil {
		return zero, err
	}
	if issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference == (risk.CaptchaEvidenceRef{}) {
		return zero, risk.ErrEvidenceUnavailable
	}
	return issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: flow, Reference: issued.Evidence.Reference})
}

func (s *SigninService) bindSigninCaptcha(command identity.Command, use risk.CaptchaEvidenceUse) (identity.Command, *kernel.CaptchaEvidencePlan, error) {
	if s.captcha == nil {
		return command, nil, nil
	}
	mapUse := riskpg.MapCaptchaUsePasswordSignin
	switch {
	case s.c.Phone != nil:
		mapUse = riskpg.MapCaptchaUsePhonePasswordSignin
	case s.c.Username != nil:
		mapUse = riskpg.MapCaptchaUseUsernamePasswordSignin
	}
	mapped, plan, err := mapUse(use, command)
	if err != nil {
		return identity.Command{}, nil, password.ErrPasswordWork
	}
	return mapped, &plan, nil
}
