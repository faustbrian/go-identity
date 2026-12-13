//go:build integration

package reference

import (
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
)

// NativeTOTPEnrollmentRecoveryForIntegration reuses the already-selected
// native enrollment owner of the genuine Reference graph. This is a parity
// fixture boundary, not a production feature or alternate signer.
func NativeTOTPEnrollmentRecoveryForIntegration(f FeatureSet) (*mfapg.TOTPEnrollmentService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.mfaEnrollment == nil || graph.mfaEnrollment.enable == nil {
		return nil, identity.UnavailableError{}
	}
	return graph.mfaEnrollment.enable, nil
}
