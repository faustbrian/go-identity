//go:build integration

package reference

import (
	"context"
	"errors"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// NativeOTPProofErasureHistoryForIntegration supplies only the forward native
// history of the exact selected OTP verifier. It does not expose a product API
// or choose anonymization authority in this OTP-only Reference profile.
func NativeOTPProofErasureHistoryForIntegration(ctx context.Context, f FeatureSet) (migrations.Source, error) {
	if _, err := f.MFAOTPActiveStepUp(); err != nil {
		return nil, err
	}
	catalog, err := (StoreSet{state: f.state}).migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == "identity_mfa_otp" && len(h.history) != 0 {
			return mfapg.UserAnonymizeOTPVerificationErasureMigrationSource{
				Base: fixedMigrationSource(h.history), Version: h.history[len(h.history)-1].Version() + 1,
			}, nil
		}
	}
	return nil, errors.New("native OTP verification history is not selected")
}
