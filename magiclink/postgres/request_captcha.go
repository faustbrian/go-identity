package magiclinkpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// RequestCaptchaConfig selects native CAPTCHA-protected link requests only.
// ConfigurationID pins borrowed verifier/clock semantics. Repository must retain
// matching original CAPTCHA custody. Issuer.Executor must be nil: the service
// supplies the native executor. Callbacks honor cancellation, retain no provider
// response and support concurrent calls. No transport or consume policy changes.
type RequestCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpostgres.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

// Format hides verifier configuration and retained keys.
func (RequestCaptchaConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("magiclinkpostgres.RequestCaptchaConfig(redacted)"))
}

// MarshalJSON rejects implicit composition export.
func (RequestCaptchaConfig) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// MarshalText rejects implicit composition export.
func (RequestCaptchaConfig) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// LogValue redacts verifier configuration and retained keys.
func (RequestCaptchaConfig) LogValue() slog.Value {
	return slog.StringValue("magiclinkpostgres.RequestCaptchaConfig(redacted)")
}

func freezeRequestCaptcha(c RequestCaptchaConfig) (*RequestCaptchaConfig, error) {
	if !visible(c.ConfigurationID, 128) || c.Repository == nil || c.Issuer.Verify == nil || c.Issuer.Clock == nil || c.Issuer.Executor != nil {
		return nil, invalid()
	}
	if !slices.Contains(c.Repository.FeatureOperations(), riskpostgres.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow)) {
		return nil, invalid()
	}
	if _, err := risk.NewCaptchaEvidenceCustody(c.Issuer); err != nil {
		return nil, invalid()
	}
	c.Issuer.Hostnames = slices.Clone(c.Issuer.Hostnames)
	c.Issuer.Origins = slices.Clone(c.Issuer.Origins)
	c.Issuer.Keys = slices.Clone(c.Issuer.Keys)
	if c.Issuer.ScoreThreshold != nil {
		threshold := *c.Issuer.ScoreThreshold
		c.Issuer.ScoreThreshold = &threshold
	}
	return &c, nil
}

// NewRequestServiceWithCaptcha selects required native one-use evidence for
// requests. Install existing counter-preparation and risk CAPTCHA/scope/use
// histories first; construction performs no IO or callbacks. Ordinary Request
// is denied on this instance. NewRequestService remains unchanged and default
// off; proof-free recovery retains its existing port and no message is resent.
func NewRequestServiceWithCaptcha(pool *database.Pool, c RequestConfig, keys *keyring.Provider, captcha RequestCaptchaConfig) (*RequestService, error) {
	frozen, err := freezeRequestCaptcha(captcha)
	if err != nil {
		return nil, err
	}
	return newRequestService(pool, c, keys, frozen)
}

// RequestWithCaptcha borrows opaque provider input for this bounded call only.
// The sole acknowledged original preparation may verify, count, issue and
// encrypt. Retries and recovery never repeat provider work or delivery.
func (s *RequestService) RequestWithCaptcha(ctx context.Context, r magiclink.CaptchaRequest) (magiclink.RequestResult, error) {
	if s == nil || s.captcha == nil || r.Validate() != nil {
		return magiclink.RequestResult{}, invalid()
	}
	token := slices.Clone(r.CaptchaToken)
	defer clear(token)
	return s.request(ctx, r.Request, token)
}

func (p *requestPhase) operation() identity.FeatureOperation {
	return p.service.operation()
}

func (s *RequestService) operation() identity.FeatureOperation {
	if s.captcha != nil {
		return kernel.MagicLinkRequestCaptchaOperation()
	}
	return requestOperation()
}

func requestCaptchaTokenField(profile, key [32]byte, token []byte) identity.FeatureField {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-magic-link-request-captcha-token-v1\x00"))
	_, _ = mac.Write(profile[:])
	_, _ = mac.Write(token)
	return identity.FeatureField{Name: "request.captcha-token", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(mac.Sum(nil))}}
}

func requestCaptchaIntent(scope kernel.RequestKeyScope, fields []identity.FeatureField, key [32]byte) ([32]byte, error) {
	frame, err := json.Marshal(struct {
		Scope  kernel.RequestKeyScope
		Fields []identity.FeatureField
	}{scope, fields})
	defer clear(frame)
	if err != nil {
		return [32]byte{}, invalid()
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-magic-link-request-captcha-intent-v1\x00"))
	_, _ = mac.Write(frame)
	return [32]byte(mac.Sum(nil)), nil
}

var _ magiclink.CaptchaRequester = (*RequestService)(nil)
