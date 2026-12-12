package reference

import (
	"cmp"
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace
// is the native forward-only retirement and allocation-cutoff ledger.
const UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace = "identity_phone_reset_historical_retirement"

const (
	phoneResetPreparationHistory = "identity_phone_reset_preparation_provenance"
	phoneResetProvenanceVersion  = 2000
	phoneResetCutoffVersion      = 2002
	phoneResetRetirementVersion  = 5300
)

// UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationSource
// returns the selected immutable native history. Apply the Reference plan and
// existing native phone input history first. Ensure all active phone reset
// writers use provenance before running this source in its declared namespace.
// Migration alone does not attribute or retire a single original.
func (s StoreSet) UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_phone_historical_input_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.phoneResetHistoricalInputHistory {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func appendPhoneResetRequestProvenanceHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	steps, err := (kernel.PhonePasswordResetRequestPreparationProvenanceMigrationSource{
		Version: phoneResetProvenanceVersion, ValidationVersion: phoneResetProvenanceVersion + 1,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: phoneResetPreparationHistory,
		history:   steps,
		owners:    map[migrations.Version]ModuleID{phoneResetProvenanceVersion: "identity/postgres", phoneResetProvenanceVersion + 1: "identity/postgres"},
		guards: []migrationGuard{{version: phoneResetProvenanceVersion, schema: "identity",
			columns:     []string{"request_key_mappings.phone_reset_request_preparation_subject_id"},
			constraints: []string{"request_key_mappings.identity_phone_reset_request_preparation_provenance_shape"},
			functions:   []string{"guard_phone_reset_request_preparation_subject"}}},
	}), nil
}

func appendPhoneResetHistoricalInputRetirementHistory(ctx context.Context, catalog []migrationHistory, includeModern, includeDiscovery bool) ([]migrationHistory, error) {
	var provenance, base []migrations.Migration
	for _, h := range catalog {
		switch h.namespace {
		case phoneResetPreparationHistory:
			provenance = h.history
		case "identity_user_anonymization", "identity_request_preparation_disposition", UserAnonymizationPhoneResetRequestInputMigrationNamespace:
			base = append(base, h.history...)
		}
	}
	cutoff, err := (kernel.PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{
		Base: fixedMigrationSource(provenance), Version: phoneResetCutoffVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	base = append(base, cutoff...)
	slices.SortFunc(base, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	full, err := (kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{
		Base: fixedMigrationSource(base), Version: phoneResetRetirementVersion, ValidationVersion: phoneResetRetirementVersion + 1,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{
		namespace: UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace,
		history:   []migrations.Migration{cutoff[len(cutoff)-1], full[len(full)-2], full[len(full)-1]},
		owners: map[migrations.Version]ModuleID{
			phoneResetCutoffVersion: "identity/postgres", phoneResetRetirementVersion: "identity/postgres", phoneResetRetirementVersion + 1: "identity/postgres",
		},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{
			{version: phoneResetCutoffVersion, schema: "identity", functions: []string{"guard_phone_reset_request_preparation_provenance_cutoff"}},
			{version: phoneResetRetirementVersion, schema: "identity", columns: []string{"identity_command_id_claims.phone_reset_request_preparation_retired_by"},
				constraints: []string{"identity_command_id_claims.identity_phone_historical_preparation_retirement_shape"}},
		},
	})
	if includeDiscovery {
		catalog, err = appendPhoneResetHistoricalInputDiscoveryHistory(ctx, catalog, full)
		if err != nil {
			return nil, err
		}
	}
	if includeModern {
		return appendPhoneResetModernInputRetirementHistory(ctx, catalog, full, provenance)
	}
	return catalog, nil
}

func (s StoreSet) requirePhoneResetRequestProvenanceStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND c.convalidated
  AND c.conname='identity_phone_reset_request_preparation_provenance_shape')
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND NOT t.tgisinternal
  AND t.tgenabled IN ('O','A') AND t.tgname='request_key_mapping_phone_reset_preparation_subject'
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_subject()'))`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func (s StoreSet) requirePhoneResetHistoricalInputRetirementStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.identity_command_id_claims') AND c.convalidated
  AND c.conname='identity_phone_historical_preparation_retirement_shape')
 AND (SELECT count(*)=3 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.identity_command_id_claims') AND NOT t.tgisinternal
  AND t.tgenabled IN ('O','A') AND t.tgname IN ('phone_historical_preparation_retirement_immutable',
     'phone_historical_preparation_retirement_no_truncate','phone_historical_preparation_retirement_requires_erasure'))
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND NOT t.tgisinternal
  AND t.tgenabled IN ('O','A') AND t.tgname='request_key_mapping_phone_reset_preparation_cutoff'
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_preparation_provenance_cutoff()'))`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
