package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// ResetRequestCaptchaConfig selects native CAPTCHA-protected email reset
// initiation. ConfigurationID pins borrowed verifier/clock semantics. Repository
// must retain matching original CAPTCHA custody. Issuer.Executor must be nil:
// only the enclosing service supplies the native executor. Callbacks must honor
// cancellation, retain no provider token and support concurrent calls.
type ResetRequestCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpostgres.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

// Format hides verifier configuration and retained keys.
func (ResetRequestCaptchaConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.ResetRequestCaptchaConfig(redacted)")
}

// MarshalJSON rejects implicit composition export.
func (ResetRequestCaptchaConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit composition export.
func (ResetRequestCaptchaConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// NewResetServiceWithRequestCaptcha selects one native one-use evidence profile
// for email reset initiation. Request must be configured. Install the existing
// counter-preparation and risk CAPTCHA/scope/use histories before use; this
// constructor performs no IO or callbacks. Ordinary ResetRequest is denied on
// the selected instance. Completion and proof-free recovery retain their ports.
// Existing NewResetService and configuration types preserve their old behavior.
func NewResetServiceWithRequestCaptcha(pool *database.Pool, c ResetConfig, keys *keyring.Provider, captcha ResetRequestCaptchaConfig) (*ResetService, error) {
	if c.Request == nil {
		return nil, password.ErrPasswordWork
	}
	// The native signup profile already owns the same verifier-only startup
	// validation and deep copy. No signup operation or runtime is selected here.
	frozen, err := freezeSignupCaptcha(&SignupCaptchaConfig{ConfigurationID: captcha.ConfigurationID, Repository: captcha.Repository, Issuer: captcha.Issuer})
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	captcha.Issuer = frozen.Issuer
	return newResetService(pool, c, keys, &captcha)
}

var _ password.CaptchaResetRequester = (*ResetService)(nil)

// ResetRequestWithCaptcha borrows the provider response for this call only.
// Complete intent is correlated before verification. Only the acknowledged
// original generation may verify, count, issue and encrypt; retries/recovery use
// the existing native journal and never repeat provider work or delivery.
func (s *ResetService) ResetRequestWithCaptcha(ctx context.Context, r password.CaptchaResetRequest) (password.ResetRequestResult, error) {
	if s == nil || s.requestCaptcha == nil || r.Validate() != nil {
		return password.ResetRequestResult{}, password.ErrPasswordWork
	}
	token := slices.Clone(r.CaptchaToken)
	defer clear(token)
	return s.resetRequest(ctx, r.Request, token)
}

func (p *resetRequestPhase) operation() identity.FeatureOperation {
	if p.emailOTP() != nil {
		return identity.OTPPasswordResetRequestOperation()
	}
	if p.service.requestCaptcha != nil {
		return kernel.PasswordResetRequestCaptchaOperation()
	}
	return resetRequestOperation()
}

func resetRequestCaptchaTokenField(profile, key [32]byte, token []byte) identity.FeatureField {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-password-reset-request-captcha-token-v1\x00"))
	_, _ = mac.Write(profile[:])
	_, _ = mac.Write(token)
	return identity.FeatureField{Name: "request.captcha-token", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(mac.Sum(nil))}}
}

func resetRequestCaptchaIntent(scope kernel.RequestKeyScope, fields []identity.FeatureField, key [32]byte) ([32]byte, error) {
	frame, err := json.Marshal(struct {
		Scope  kernel.RequestKeyScope
		Fields []identity.FeatureField
	}{scope, fields})
	defer clear(frame)
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-password-reset-request-captcha-intent-v1\x00"))
	_, _ = mac.Write(frame)
	return [32]byte(mac.Sum(nil)), nil
}
