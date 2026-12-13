//go:build integration

package reference

import (
	"context"
	"errors"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// NativeMFAContinuationScopeHistoryForIntegration supplies a pinned test-only
// migration suffix over the real selected graph, without changing Reference
// production configuration or granting an alternate cleanup authority.
func NativeMFAContinuationScopeHistoryForIntegration(ctx context.Context, f FeatureSet) (migrations.Source, error) {
	if _, err := f.UserAnonymizationPasswordMFAPrimaries(); err != nil {
		return nil, err
	}
	catalog, err := (StoreSet{state: f.state}).migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == "identity_mfa" && len(h.history) != 0 {
			last := h.history[len(h.history)-1].Version()
			return mfapg.UserAnonymizeContinuationScopeMigrationSource{
				Base: fixedMigrationSource(h.history), Version: last + 1, IndexVersion: last + 2,
			}, nil
		}
	}
	return nil, errors.New("native MFA continuation history is not selected")
}
