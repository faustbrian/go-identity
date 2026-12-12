package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace
// is the native forward-only modern guard and recipient index ledger.
const UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace = "identity_phone_reset_modern_retirement"

const (
	phoneResetModernGuardVersion = 5302
	phoneResetModernIndexVersion = 5303
)

// UserAnonymizationPhoneResetRequestModernInputRetirementMigrationSource
// returns the selected immutable modern native history. Apply the Reference
// plan and all earlier phone input histories, including historical cutoff and
// retirement, first. Apply this source with the native runner in its namespaced
// ledger; use its nontransactional phase for the concurrent index. Applying
// migrations does not inspect or erase any original.
func (s StoreSet) UserAnonymizationPhoneResetRequestModernInputRetirementMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_phone_modern_input_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.phoneResetModernInputHistory {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func appendPhoneResetModernInputRetirementHistory(ctx context.Context, catalog []migrationHistory, history, provenance []migrations.Migration) ([]migrationHistory, error) {
	guard, err := (kernel.UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource{
		Base: fixedMigrationSource(history), Version: phoneResetModernGuardVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index, err := (kernel.UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource{
		Base: fixedMigrationSource(provenance), Version: phoneResetModernIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace,
		history:   []migrations.Migration{guard[len(guard)-1], index[len(index)-1]},
		owners: map[migrations.Version]ModuleID{
			phoneResetModernGuardVersion: "identity/postgres", phoneResetModernIndexVersion: "identity/postgres",
		},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: phoneResetModernGuardVersion, schema: "identity",
			functions: []string{"phone_modern_preparation_admitted", "require_phone_modern_input_disposition"}}},
	}), nil
}

func (s StoreSet) requirePhoneResetModernInputRetirementStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 pg_catalog.to_regprocedure('identity.phone_modern_preparation_admitted(bytea,bytea)') IS NOT NULL
 AND pg_catalog.to_regprocedure('identity.require_phone_modern_input_disposition(identity.request_key_mappings,identity.request_key_mappings)') IS NOT NULL
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid = pg_catalog.to_regclass('identity.request_key_mappings_phone_reset_modern_input')
  AND i.indrelid = pg_catalog.to_regclass('identity.request_key_mappings') AND i.indisvalid AND i.indisready AND i.indislive)`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
