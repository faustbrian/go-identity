package reference

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// PasswordTrustedDeviceUse exposes only the explicitly selected direct-Go
// remembered-device password completion. It mounts no HTTP route. Startup,
// tenant, deadline and shutdown admission apply even to retained handles.
func (f FeatureSet) PasswordTrustedDeviceUse() (MFATrustedDeviceUseService, error) {
	s := f.state
	if s == nil {
		return nil, invalidTrustedDeviceUse()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.passwordTrustedDeviceUse == nil {
		return nil, identity.UnavailableError{}
	}
	return composedTrustedDeviceUse{state: s}, nil
}

type composedTrustedDeviceUse struct {
	state *storeState
	phone bool
}

func (f composedTrustedDeviceUse) owner() *passwordTrustedDeviceUseService {
	if f.phone {
		return f.state.features.phoneSignin.trustedDeviceUse
	}
	return f.state.features.passwordTrustedDeviceUse
}

func (f composedTrustedDeviceUse) TrustedDeviceUse(ctx context.Context, r MFATrustedDeviceUseRequest) (MFATrustedDeviceUseResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return MFATrustedDeviceUseResult{}, err
	}
	defer done()
	return f.owner().TrustedDeviceUse(w, r)
}
func (f composedTrustedDeviceUse) RecoverTrustedDeviceUse(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (MFATrustedDeviceUseResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return MFATrustedDeviceUseResult{}, err
	}
	defer done()
	return f.owner().RecoverTrustedDeviceUse(w, q, caller)
}

var _ MFATrustedDeviceUseService = composedTrustedDeviceUse{}
