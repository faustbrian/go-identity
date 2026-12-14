package reference

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/password"
)

// OAuthFirstPasswordService exposes the selected native original OAuth start,
// callback and keyed initial-password workflow without HTTP. All methods join
// graph initialization, tenant, deadline and shutdown admission. The native
// producer alone verifies the provider; its original signed proof is consumed
// by the native password owner in the existing sole Work. No method creates
// a replacement source session or retries an ambiguous provider exchange.
type OAuthFirstPasswordService struct{ state *storeState }

var _ password.KeyedOAuthFirstPasswordService = (*OAuthFirstPasswordService)(nil)

// OAuthFirstPassword returns the selected Go port without I/O or admission.
// Obtaining the handle neither initializes storage nor enables HTTP.
func (f FeatureSet) OAuthFirstPassword() (*OAuthFirstPasswordService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_first_password"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.oauthFirstPassword == nil || s.features.oauthFirstPassword.producer == nil || s.features.oauthFirstPassword.keyed == nil {
		return nil, identity.UnavailableError{}
	}
	return &OAuthFirstPasswordService{state: s}, nil
}

func (f *OAuthFirstPasswordService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *oauthFirstPasswordState, func(), error) {
	if f == nil || f.state == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_oauth_first_password"}
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	owner := f.state.features.oauthFirstPassword
	if owner == nil || owner.producer == nil || owner.keyed == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, owner, done, nil
}

// Start preserves the original OAuth session/provider and keyed native RP state.
// Its output grants neither password authority nor a new local session.
func (f *OAuthFirstPasswordService) Start(ctx context.Context, r oauthpg.ReauthenticationStartRequest) (oauthpg.ReauthenticationStartResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return oauthpg.ReauthenticationStartResult{}, err
	}
	defer done()
	return owner.producer.Start(w, r)
}

// Callback delegates one original provider exchange and committed signed proof.
// The caller retains responsibility for destroying its borrowed callback input.
func (f *OAuthFirstPasswordService) Callback(ctx context.Context, r oauthpg.ReauthenticationCallbackRequest) (oauthpg.ReauthenticationResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return oauthpg.ReauthenticationResult{}, err
	}
	defer done()
	return owner.producer.Callback(w, r)
}

// RecoverReauthentication returns only the native original signed historical
// result under current query authorization. It accepts no code/state or browser
// secrets, renews no proof and never restarts provider exchange.
func (f *OAuthFirstPasswordService) RecoverReauthentication(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (oauthpg.ReauthenticationResult, error) {
	w, owner, done, err := f.enter(ctx, q.TenantID)
	if err != nil {
		return oauthpg.ReauthenticationResult{}, err
	}
	defer done()
	return owner.producer.Recover(w, q, caller)
}

// Set preserves the exact original key/intent, current OAuth authority, HIBP and
// atomic first material creation. The caller destroys Password after the call.
func (f *OAuthFirstPasswordService) Set(ctx context.Context, r password.KeyedOAuthFirstPasswordRequest) (password.OAuthFirstPasswordResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return password.OAuthFirstPasswordResult{}, err
	}
	defer done()
	return owner.keyed.Set(w, r)
}

// Recover returns only original password-command metadata under current query
// authorization, without password, proof, cookie, CSRF, renewal or issuance.
func (f *OAuthFirstPasswordService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (password.OAuthFirstPasswordResult, error) {
	w, owner, done, err := f.enter(ctx, q.TenantID)
	if err != nil {
		return password.OAuthFirstPasswordResult{}, err
	}
	defer done()
	return owner.keyed.Recover(w, q, caller)
}

func (*OAuthFirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthFirstPasswordService(redacted)"))
}
func (*OAuthFirstPasswordService) LogValue() slog.Value {
	return slog.StringValue("reference.OAuthFirstPasswordService(redacted)")
}
func (*OAuthFirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*OAuthFirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
