//go:build integration

package reference

import (
	"context"
	"errors"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// NativeTOTPProofErasureForIntegration borrows the exact private MFA owner
// already selected by the real Reference graph. It does not expose a product
// API or set up an alternate signer, result policy, or cleanup authority.
func NativeTOTPProofErasureForIntegration(ctx context.Context, f FeatureSet) (*mfapg.TOTPActiveStepUpService, migrations.Source, error) {
	if err := f.mfaEnrollmentSelected(); err != nil {
		return nil, nil, err
	}
	owner := f.state.features.mfaEnrollment.stepup
	if owner == nil {
		return nil, nil, errors.New("native TOTP proof owner is not selected")
	}
	catalog, err := (StoreSet{state: f.state}).migrationCatalog(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, h := range catalog {
		if h.namespace == "identity_mfa" && len(h.history) != 0 {
			return owner, mfapg.UserAnonymizeTOTPVerificationErasureMigrationSource{
				Base: fixedMigrationSource(h.history), Version: h.history[len(h.history)-1].Version() + 1,
			}, nil
		}
	}
	return nil, nil, errors.New("native TOTP proof migration history is not selected")
}
