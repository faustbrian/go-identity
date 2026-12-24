package reference

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// MagicLinkRequestService combines the public native workflow and frozen
// normalization consumed by selected HTTP. Normalization confers no authority.
type MagicLinkRequestService interface {
	magiclink.RequestService
	magichttp.RequestService
	magichttp.RequestRiskRefuser
}

// MagicLinkCaptchaRequestService adds the selected native request port to the
// existing parser and recovery contracts. The selected owner denies ordinary
// Request rather than relaxing CAPTCHA policy.
type MagicLinkCaptchaRequestService interface {
	MagicLinkRequestService
	magiclink.CaptchaRequester
	CaptchaRejected(error) bool
}

// MagicLinkConsumeService combines native consumption/recovery and authenticated
// original rate-source lookup. No source metadata may be exposed to a client.
type MagicLinkConsumeService interface {
	magiclink.ConsumptionService
	magichttp.ConsumeService
}

// MagicLinkRequest returns the selected native owner without IO or startup.
// Calls retain graph initialization, bounded lifetime and tenant admission;
// normalization is a state-neutral parser and has no caller-selected tenant.
// Retained handles deny after Close, including recovery and normalization.
func (f FeatureSet) MagicLinkRequest() (MagicLinkRequestService, error) {
	owner, err := f.magicLinkRequest(false)
	if err != nil {
		return nil, err
	}
	return owner, nil
}

// MagicLinkRequestWithCaptcha returns the explicitly selected native owner.
// Obtaining the port does not enable HTTP or start provider work.
func (f FeatureSet) MagicLinkRequestWithCaptcha() (MagicLinkCaptchaRequestService, error) {
	owner, err := f.magicLinkRequest(true)
	if err != nil {
		return nil, err
	}
	return composedMagicCaptchaRequest{owner}, nil
}

func (f FeatureSet) magicLinkRequest(requireCaptcha bool) (composedMagicRequest, error) {
	s := f.state
	if s == nil {
		return composedMagicRequest{}, identity.InvalidInputError{Field: "reference_magic_link"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.magicRequest == nil || requireCaptcha && !s.features.magicLinkCaptcha {
		return composedMagicRequest{}, identity.UnavailableError{}
	}
	return composedMagicRequest{state: s}, nil
}

// MagicLinkConsume returns explicit consumption only when independently
// selected. Obtaining a handle enables neither a route nor session issuance.
// Every call retains current graph startup/tenant/shutdown guards.
func (f FeatureSet) MagicLinkConsume() (MagicLinkConsumeService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_magic_link_consume"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.magicConsume == nil {
		return nil, identity.UnavailableError{}
	}
	return composedMagicConsume{state: s}, nil
}

type composedMagicRequest struct{ state *storeState }
type composedMagicCaptchaRequest struct{ composedMagicRequest }
type composedMagicConsume struct{ state *storeState }

func (f composedMagicCaptchaRequest) RequestWithCaptcha(ctx context.Context, r magiclink.CaptchaRequest) (magiclink.RequestResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.Request.TenantID)
	if err != nil {
		return magiclink.RequestResult{}, err
	}
	defer done()
	return f.state.features.magicRequest.RequestWithCaptcha(w, r)
}

// CaptchaRejected classifies only the selected native owner's rejection.
func (f composedMagicCaptchaRequest) CaptchaRejected(err error) bool {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	return f.state.features != nil && f.state.features.magicLinkCaptcha && f.state.features.magicRequest != nil && f.state.features.magicRequest.CaptchaRejected(err)
}

// RiskRefusal classifies only the native owner's journaled risk refusal.
func (f composedMagicRequest) RiskRefusal(err error) (time.Duration, bool) {
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.features == nil || f.state.features.magicRequest == nil {
		return 0, false
	}
	return f.state.features.magicRequest.RiskRefusal(err)
}

// KeyedRequestReplay forwards the native read-only committed-replay probe, so
// the HTTP request route skips only its destination bucket for an exact
// replay of a committed request from the same original browser.
func (f composedMagicRequest) KeyedRequestReplay(ctx context.Context, r magiclink.RequestRequest) (bool, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return false, err
	}
	defer done()
	return f.state.features.magicRequest.KeyedRequestReplay(w, r)
}

// KeyedCaptchaRequestReplay is KeyedRequestReplay for the CAPTCHA-selected
// owner; the token is not part of the matched request.
func (f composedMagicCaptchaRequest) KeyedCaptchaRequestReplay(ctx context.Context, r magiclink.CaptchaRequest) (bool, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.Request.TenantID)
	if err != nil {
		return false, err
	}
	defer done()
	return f.state.features.magicRequest.KeyedCaptchaRequestReplay(w, r)
}

func (f composedMagicRequest) Request(ctx context.Context, r magiclink.RequestRequest) (magiclink.RequestResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return magiclink.RequestResult{}, err
	}
	defer done()
	return f.state.features.magicRequest.Request(w, r)
}
func (f composedMagicRequest) RequestRateSource(ctx context.Context, input email.AddressInput) (string, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return "", err
	}
	defer done()
	return f.state.features.magicRequest.RequestRateSource(w, input)
}
func (f composedMagicRequest) RecoverRequest(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (magiclink.RequestResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return magiclink.RequestResult{}, err
	}
	defer done()
	return f.state.features.magicRequest.RecoverRequest(w, q, caller)
}
func (f composedMagicConsume) Consume(ctx context.Context, r magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return magiclink.ConsumeResult{}, err
	}
	defer done()
	return f.state.features.magicConsume.Consume(w, r)
}
func (f composedMagicConsume) ConsumeRateSource(ctx context.Context, r magiclink.ConsumeRequest) (identity.UserID, string, time.Duration, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return "", "", 0, err
	}
	defer done()
	return f.state.features.magicConsume.ConsumeRateSource(w, r)
}
func (f composedMagicConsume) RecoverConsume(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (magiclink.ConsumeResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return magiclink.ConsumeResult{}, err
	}
	defer done()
	return f.state.features.magicConsume.RecoverConsume(w, q, caller)
}

var _ MagicLinkRequestService = composedMagicRequest{}
var _ MagicLinkCaptchaRequestService = composedMagicCaptchaRequest{}
var _ MagicLinkConsumeService = composedMagicConsume{}
