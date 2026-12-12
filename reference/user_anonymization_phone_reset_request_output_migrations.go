package reference

import (
	"context"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPhoneResetRequestOriginIndexNamespace is Capability's
// independent opt-in ledger for original phone reset grant discovery.
const UserAnonymizationPhoneResetRequestOriginIndexNamespace = capabilitypg.PhoneResetDeliveryIndexMigrationNamespace

// UserAnonymizationPhoneResetRequestOutputMigrationNamespace is the separate
// native ledger for the phone request output guard and validation.
const UserAnonymizationPhoneResetRequestOutputMigrationNamespace = "identity_user_anon_phone_reset_request_output"

func phoneResetRequestOriginIndexSource() (migrations.Source, error) {
	return migrations.NewFSSource(ownedMigrationFiles{capabilitypg.PhoneResetDeliveryIndexMigrations()}, ".")
}

func phoneResetRequestOutputMigrationSource() migrations.Source {
	return kernel.UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 1, ValidationVersion: 2}
}

// UserAnonymizationPhoneResetRequestOriginMigrationSource exposes the native
// concurrent Capability index for input or output, including retained history.
// Apply the Reference transactional plan first, then any selected predecessor
// indexes/guards, this source in its published namespace, and finally the
// selected phone request guards. It performs no disposal.
func (s StoreSet) UserAnonymizationPhoneResetRequestOriginMigrationSource() (migrations.Source, error) {
	if !s.phoneResetRequestOutputHistorySelected() && !s.phoneResetRequestInputHistorySelected() {
		return nil, identity.UnavailableError{}
	}
	return phoneResetRequestOriginIndexSource()
}

// UserAnonymizationPhoneResetRequestOutputMigrationSource exposes only the
// additive native phone request guard and separate validation. Install all
// predecessors and the selected Capability phone origin index first, then run
// it in UserAnonymizationPhoneResetRequestOutputMigrationNamespace. Keep this
// history selected after disabling dispatch; original bytes remain unchanged.
func (s StoreSet) UserAnonymizationPhoneResetRequestOutputMigrationSource() (migrations.Source, error) {
	if !s.phoneResetRequestOutputHistorySelected() {
		return nil, identity.UnavailableError{}
	}
	return phoneResetRequestOutputMigrationSource(), nil
}

func (s StoreSet) phoneResetRequestOutputHistorySelected() bool {
	if s.state == nil {
		return false
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	return !s.state.closed && f != nil && f.userAnonymization != nil && f.userAnonymization.phoneResetRequestOutputHistory
}

func (s StoreSet) userAnonymizationPhoneResetRequestOutputMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.phoneResetRequestOutputHistory {
		return catalog, nil
	}
	indexHistory, err := phoneResetRequestOriginIndexHistory(ctx)
	if err != nil {
		return nil, err
	}
	outputSteps, err := phoneResetRequestOutputMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog,
		indexHistory,
		migrationHistory{
			namespace: UserAnonymizationPhoneResetRequestOutputMigrationNamespace,
			history:   outputSteps, nativeOnly: true, nativeAfterReference: true,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity", columns: []string{
				"commands.phone_reset_request_output_erased_cascade_id", "commands.phone_reset_request_output_erased_generation",
			}, constraints: []string{"commands.identity_phone_reset_request_output_disposition_shape"}, functions: []string{"guard_phone_reset_request_output_disposition"}}},
		},
	), nil
}

func phoneResetRequestOriginIndexHistory(ctx context.Context) (migrationHistory, error) {
	index, err := phoneResetRequestOriginIndexSource()
	if err != nil {
		return migrationHistory{}, err
	}
	steps, err := index.Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	return migrationHistory{
		namespace: UserAnonymizationPhoneResetRequestOriginIndexNamespace,
		history:   steps, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{1: "capability/postgres/identity"},
		guards: []migrationGuard{{version: 1, schema: "public", tables: []string{"capability_identity_one_use_phone_password_reset_origin_idx"}}},
	}, nil
}

func (s StoreSet) requireUserAnonymizationPhoneResetRequestOutputStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_identity_one_use_phone_password_reset_origin_idx')
  AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use') AND i.indisvalid AND i.indisready AND i.indislive)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.commands') AND c.convalidated
  AND c.conname='identity_phone_reset_request_output_disposition_shape')
 AND (SELECT count(*)=2 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_phone_reset_request_output_disposition()')
  AND ((t.tgname='identity_phone_reset_request_output_disposition_insert' AND t.tgtype=7) OR
       (t.tgname='identity_phone_reset_request_output_disposition_update' AND t.tgtype=19)))
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgname='identity_command_preparation_immutable' AND t.tgtype=19
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_command_preparation()')
  AND position('phone_reset_request_output_erased_cascade_id' in pg_catalog.pg_get_triggerdef(t.oid))>0
  AND position('password_reset_request_output_erased_cascade_id' in pg_catalog.pg_get_triggerdef(t.oid))>0)`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
