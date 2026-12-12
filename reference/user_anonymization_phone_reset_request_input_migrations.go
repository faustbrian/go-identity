package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPhoneResetRequestInputMigrationNamespace is the separate
// native ledger for the forward-only phone request input guard.
const UserAnonymizationPhoneResetRequestInputMigrationNamespace = "identity_user_anon_phone_reset_request_input"

func phoneResetRequestInputMigrationSource() kernel.UserAnonymizePhoneResetRequestInputMigrationSource {
	return kernel.UserAnonymizePhoneResetRequestInputMigrationSource{Version: 1}
}

// UserAnonymizationPhoneResetRequestInputMigrationSource returns the guard
// when input dispatch or history is selected. Apply the Reference transactional
// plan and the shared native phone origin index before applying this source in
// UserAnonymizationPhoneResetRequestInputMigrationNamespace. It erases no data.
func (s StoreSet) UserAnonymizationPhoneResetRequestInputMigrationSource() (migrations.Source, error) {
	if !s.phoneResetRequestInputHistorySelected() {
		return nil, identity.UnavailableError{}
	}
	return phoneResetRequestInputMigrationSource(), nil
}

func (s StoreSet) phoneResetRequestInputHistorySelected() bool {
	if s.state == nil {
		return false
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	return !s.state.closed && f != nil && f.userAnonymization != nil && f.userAnonymization.phoneResetRequestInputHistory
}

func (s StoreSet) userAnonymizationPhoneResetRequestInputMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if !n.phoneResetRequestInputHistory {
		return catalog, nil
	}
	if !n.phoneResetRequestOutputHistory {
		index, err := phoneResetRequestOriginIndexHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, index)
	}
	steps, err := phoneResetRequestInputMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPhoneResetRequestInputMigrationNamespace,
		history:   steps, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{1: "identity/postgres"},
		guards: []migrationGuard{{version: 1, schema: "identity", functions: []string{"guard_phone_reset_request_input_disposition"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationPhoneResetRequestInputStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_identity_one_use_phone_password_reset_origin_idx')
  AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use') AND i.indisvalid AND i.indisready AND i.indislive)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND NOT t.tgisinternal
  AND t.tgenabled IN ('O','A') AND t.tgtype=19 AND t.tgconstraint=0 AND t.tgqual IS NOT NULL
  AND t.tgname='request_key_mapping_phone_reset_request_guard'
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_input_disposition()'))`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
