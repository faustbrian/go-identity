package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
)

// PasswordSignin returns the selected native password-login and recovery owner.
// Obtaining a handle starts no IO or HTTP route. Every call requires initialized
// graph custody, an allowed tenant and the graph's bounded lifetime. Retained
// handles deny after Close, including historical recovery.
// Only a CAPTCHA-selected handle additionally exposes SigninWithCaptcha;
// its ordinary Signin call remains closed by the same selected native owner.
func (f FeatureSet) PasswordSignin() (password.SigninService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_password_signin"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.passwordSignin == nil {
		return nil, identity.UnavailableError{}
	}
	owner := composedPasswordSignin{state: s}
	if s.features.signinCaptcha {
		return composedPasswordSigninCaptcha{composedPasswordSignin: owner}, nil
	}
	return owner, nil
}

type composedPasswordSignin struct{ state *storeState }

type composedPasswordSigninCaptcha struct{ composedPasswordSignin }

func (f composedPasswordSigninCaptcha) SigninWithCaptcha(ctx context.Context, r password.SigninRequest, token []byte) (password.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return password.SigninResult{}, err
	}
	defer done()
	return f.state.features.passwordSignin.SigninWithCaptcha(w, r, token)
}

func (f composedPasswordSignin) Signin(ctx context.Context, r password.SigninRequest) (password.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return password.SigninResult{}, err
	}
	defer done()
	return f.state.features.passwordSignin.Signin(w, r)
}

// SigninRateSource retains graph startup, tenant and shutdown admission while
// authenticating the original flow through the native owner. Its identifier is
// rate-budget input only; it confers no authority to issue a session.
func (f composedPasswordSignin) SigninRateSource(ctx context.Context, r password.SigninRequest) (string, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return "", err
	}
	defer done()
	return f.state.features.passwordSignin.SigninRateSource(w, r)
}

func (f composedPasswordSignin) RecoverSignin(ctx context.Context, r password.SigninRecoveryRequest) (password.SigninResult, error) {
	q, _, err := r.Recovery.Bindings()
	if err != nil {
		return password.SigninResult{}, err
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return password.SigninResult{}, err
	}
	defer done()
	return f.state.features.passwordSignin.RecoverSignin(w, r)
}

var _ password.SigninService = composedPasswordSignin{}
var _ passwordhttp.SigninService = composedPasswordSignin{}
var _ password.SigninService = composedPasswordSigninCaptcha{}
var _ passwordhttp.SigninService = composedPasswordSigninCaptcha{}
