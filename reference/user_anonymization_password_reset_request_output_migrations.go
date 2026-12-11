package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordResetRequestOutputMigrationNamespace is the native
// ledger for the reset-request output guard and its separate validation.
const UserAnonymizationPasswordResetRequestOutputMigrationNamespace = "identity_user_anon_reset_request_output"

func passwordResetRequestOutputMigrationSource() migrations.Source {
	return kernel.UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 1, ValidationVersion: 2}
}

// UserAnonymizationPasswordResetRequestOutputMigrationSource exposes the native
// successor even if dispatch is disabled. Install the Reference transactional
// plan and then the shared Capability reset origin index before running this
// source in UserAnonymizationPasswordResetRequestOutputMigrationNamespace.
func (s StoreSet) UserAnonymizationPasswordResetRequestOutputMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.resetRequestOutputHistory {
		return nil, identity.UnavailableError{}
	}
	return passwordResetRequestOutputMigrationSource(), nil
}

func userAnonymizationPasswordResetRequestOutputMigrationCatalog(ctx context.Context, catalog []migrationHistory, selected bool) ([]migrationHistory, error) {
	if !selected {
		return catalog, nil
	}
	history, err := passwordResetRequestOutputMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	const owner ModuleID = "identity/postgres"
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasswordResetRequestOutputMigrationNamespace,
		history:   history, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 1, schema: "identity", columns: []string{
			"commands.password_reset_request_output_erased_cascade_id", "commands.password_reset_request_output_erased_generation",
		}, constraints: []string{"commands.identity_password_reset_request_output_disposition_shape"}, functions: []string{"guard_password_reset_request_output_disposition"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationPasswordResetRequestOutputStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=2 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.commands') AND c.convalidated
  AND (c.conname='identity_password_reset_request_output_disposition_shape' OR
   c.conname='identity_password_reset_output_disposition_shape' AND position('identity.phone.password-reset-complete' in pg_catalog.pg_get_constraintdef(c.oid))>0))
 AND (SELECT count(*)=2 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_password_reset_request_output_disposition()')
  AND ((t.tgname='identity_password_reset_request_output_disposition_insert' AND t.tgtype=7) OR
       (t.tgname='identity_password_reset_request_output_disposition_update' AND t.tgtype=19)))
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgname='identity_command_preparation_immutable' AND t.tgtype=19
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_command_preparation()')
  AND position('password_reset_request_output_erased_cascade_id' in pg_catalog.pg_get_triggerdef(t.oid))>0)`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
