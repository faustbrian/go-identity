package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
)

// SignupCaptchaConfig selects native CAPTCHA issuance for password or username signup.
// Nil disables this optional composition. ConfigurationID versions the borrowed
// provider and clock semantics; callbacks must honor cancellation and support
// concurrent calls. Repository must select the matching immutable CAPTCHA
// custody and retain original issuance for native PrepareUse. The enclosing
// signup service owns the sole generation selector and caller/pool lifetimes.
// Issuer.Executor must be nil: only the native executor is admitted here.
type SignupCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpostgres.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

// Format prevents verifier configuration and retained key disclosure.
func (SignupCaptchaConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.SignupCaptchaConfig(redacted)")
}

// MarshalJSON rejects implicit export of runtime composition.
func (SignupCaptchaConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of runtime composition.
func (SignupCaptchaConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func freezeSignupCaptcha(c *SignupCaptchaConfig) (*SignupCaptchaConfig, error) {
	if c == nil {
		return nil, nil
	}
	if !reauthenticationText(c.ConfigurationID, 128) || c.Repository == nil || c.Issuer.Verify == nil || c.Issuer.Clock == nil || c.Issuer.Executor != nil {
		return nil, risk.ErrInvalidPolicy
	}
	operation := riskpostgres.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow)
	if !slices.Contains(c.Repository.FeatureOperations(), operation) {
		return nil, risk.ErrInvalidPolicy
	}
	if _, err := risk.NewCaptchaEvidenceCustody(c.Issuer); err != nil {
		return nil, risk.ErrInvalidPolicy
	}
	frozen := *c
	frozen.Issuer.Hostnames = slices.Clone(c.Issuer.Hostnames)
	frozen.Issuer.Origins = slices.Clone(c.Issuer.Origins)
	frozen.Issuer.Keys = slices.Clone(c.Issuer.Keys)
	if c.Issuer.ScoreThreshold != nil {
		threshold := *c.Issuer.ScoreThreshold
		frozen.Issuer.ScoreThreshold = &threshold
	}
	return &frozen, nil
}

func signupCaptchaIssuanceID(b identity.CommandBinding) (identity.CommandID, error) {
	operation := signupBindingOperation(b)
	if b.ValidateFor(operation) != nil {
		return "", risk.ErrInvalidEvidenceRequest
	}
	// Native CAPTCHA use requires an issuance command distinct from its consumer.
	// The original journal-owned tenant/command select one stable issuance across
	// retries; canonical directory IDs exclude the NUL framing delimiter.
	domain := "identity-password-signup-captcha-issuance-v1"
	if operation == usernameSignupOperation() {
		domain = "identity-username-signup-captcha-issuance-v1"
	}
	digest := sha256.Sum256([]byte(domain + "\x00" + string(b.TenantID) + "\x00" + string(b.CommandID)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || id == b.CommandID {
		return "", risk.ErrInvalidEvidenceRequest
	}
	return id, nil
}

func signupCaptchaExecutor(executor riskpostgres.ExecutorConfig, b identity.CommandBinding, intentDigest [32]byte) (riskpostgres.CaptchaExecutorConfig, error) {
	if b.ValidateFor(signupBindingOperation(b)) != nil || intentDigest == ([32]byte{}) || executor.PolicyID != b.PolicyID || executor.Caller.Validate() != nil || uint64(executor.Caller.PolicyRevision) != b.PolicyVersion {
		return riskpostgres.CaptchaExecutorConfig{}, risk.ErrInvalidEvidenceRequest
	}
	r := executor.Caller.Request
	if string(r.Tenant) != string(b.TenantID) || string(r.Subject.ID) != string(b.ActorID) || r.Subject.Kind != b.ActorKind || string(r.Action) != b.OperationID || r.Resource.Type != "identity.request-admission" || string(r.Resource.ID) != b.OperationID {
		return riskpostgres.CaptchaExecutorConfig{}, risk.ErrInvalidEvidenceRequest
	}
	flow := risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: b.AnonymousFlowID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(intentDigest[:])}
	if _, err := risk.NewFlowContext(flow); err != nil {
		return riskpostgres.CaptchaExecutorConfig{}, risk.ErrInvalidEvidenceRequest
	}
	executor.Caller = executor.Caller.Clone()
	executor.Caller.Request.Action = authorization.Action(riskpostgres.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	executor.Caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	return riskpostgres.CaptchaExecutorConfig{Executor: executor, Flow: flow}, nil
}

// The caller invokes this only after the existing durable generation-start
// fence. This helper owns no selector, retry loop, cache or private transaction.
func issueSignupCaptcha(ctx context.Context, c *SignupCaptchaConfig, executor riskpostgres.ExecutorConfig, b identity.CommandBinding, intentDigest [32]byte, token []byte) (risk.CaptchaEvidenceUse, error) {
	if ctx == nil || c == nil {
		return risk.CaptchaEvidenceUse{}, risk.ErrInvalidEvidenceRequest
	}
	if err := identity.CallerCause(ctx); err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	frozen, err := freezeSignupCaptcha(c)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	command, err := signupCaptchaIssuanceID(b)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	composition, err := signupCaptchaExecutor(executor, b, intentDigest)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	composition.Executor.Repository = frozen.Repository
	native, err := riskpostgres.NewCaptchaExecutor(composition)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	issuerConfig := frozen.Issuer
	issuerConfig.Executor = native
	issuer, err := risk.NewCaptchaEvidenceIssuer(issuerConfig)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	flow, err := risk.NewFlowContext(composition.Flow)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(command), Flow: flow}, token)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	issued, err := issuer.Issue(ctx, intent, token)
	if err != nil {
		return risk.CaptchaEvidenceUse{}, err
	}
	if issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference == (risk.CaptchaEvidenceRef{}) {
		return risk.CaptchaEvidenceUse{}, risk.ErrEvidenceUnavailable
	}
	return issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: flow, Reference: issued.Evidence.Reference})
}
