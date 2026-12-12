package reference

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// MFATrustedDeviceRevocation returns explicitly selected native self-revocation
// and credential-free recovery under the graph's tenant and lifetime guards.
// It selects no HTTP route or trusted-device signin or rotation.
func (f FeatureSet) MFATrustedDeviceRevocation() (mfa.TrustedDeviceRevocationService, error) {
	if err := f.mfaEnrollmentSelected(); err != nil {
		return nil, err
	}
	if f.state.features.mfaEnrollment.revoke == nil {
		return nil, identity.UnavailableError{}
	}
	return composedMFATrustedDeviceRevocation{state: f.state}, nil
}

type composedMFATrustedDeviceRevocation struct{ state *storeState }

func (f composedMFATrustedDeviceRevocation) TrustedDeviceRevoke(ctx context.Context, r mfa.TrustedDeviceRevokeRequest) (mfa.TrustedDeviceRevokeResult, error) {
	work, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.TrustedDeviceRevokeResult{}, err
	}
	defer done()
	return f.state.features.mfaEnrollment.revoke.TrustedDeviceRevoke(work, r)
}

func (f composedMFATrustedDeviceRevocation) RecoverTrustedDeviceRevoke(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.TrustedDeviceRevokeResult, error) {
	work, done, err := (composedPasswordReset{state: f.state}).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.TrustedDeviceRevokeResult{}, err
	}
	defer done()
	return f.state.features.mfaEnrollment.revoke.RecoverTrustedDeviceRevoke(work, q, caller)
}
