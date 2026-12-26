package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type passwordMaterialHistoryMode uint8

const (
	passwordMaterialPrepare passwordMaterialHistoryMode = iota + 1
	passwordMaterialCutover
)

func (c UserAnonymizationConfiguration) passwordMaterialHistoryMode() passwordMaterialHistoryMode {
	if c.passwordMaterialErasureSelected() || c.RetainPasswordMaterialErasureHistory {
		return passwordMaterialCutover
	}
	if c.PreparePasswordMaterialErasureHistory {
		return passwordMaterialPrepare
	}
	return 0
}

func (s StoreSet) userAnonymizationPasswordMaterialMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	mode := s.state.features.userAnonymization.passwordMaterialHistory
	if mode == 0 {
		return catalog, nil
	}
	// Verify native predecessors with their stable native numbering. Store
	// only the unchanged native suffix in its own Reference namespace. Cutover
	// requires a separate plan after Add and Validate are committed.
	base := passwordpg.MigrationSource{}
	const first = 70
	history, err := (passwordpg.UserAnonymizeMaterialMigrationSource{
		Base: base, AddVersion: first, ValidateVersion: first + 1, CutoverVersion: first + 2,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	suffix := history[len(history)-3:]
	const owner ModuleID = "identity/password/postgres"
	owned := migrationHistory{
		namespace: "identity_password_user_anonymization_material", owners: make(map[migrations.Version]ModuleID, 3),
		guards: []migrationGuard{{version: first, schema: "identity_password",
			columns: []string{"credentials.erased_cascade_id", "credentials.erased_generation", "credentials.erased_contract_version",
				"credentials.erased_contract_fingerprint", "credentials.erased_retention_policy_version"},
			constraints: []string{"credentials.credentials_user_anonymize_material"}}},
	}
	if mode == passwordMaterialPrepare {
		suffix = suffix[:2]
	} else {
		owned.activationBoundary = first + 2
	}
	owned.history = suffix
	for _, step := range suffix {
		owned.owners[step.Version()] = owner
	}
	return append(catalog, owned), nil
}

func (s StoreSet) requireUserAnonymizationPasswordMaterialStorage(ctx context.Context, mode passwordMaterialHistoryMode) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_password.credentials') AND c.contype='c' AND c.convalidated
  AND c.conname='credentials_user_anonymize_material')
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=pg_catalog.to_regclass('identity_password.credentials') AND a.attname='encoded_hash'
  AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull=(NOT $1::boolean))
 AND (EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_password.credentials') AND c.conname='credentials_encoded_hash_check'))=(NOT $1::boolean)`,
		mode == passwordMaterialCutover).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
