package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	oauthFirstPasswordRPHistory     = "identity_social_oauth_reauthentication"
	oauthFirstPasswordKernelHistory = "identity_social_oauth_reauthentication_kernel"
)

func (s StoreSet) oauthFirstPasswordMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.oauthFirstPassword == nil {
		return catalog, nil
	}
	if f.socialOAuth == nil || len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_oauth_first_password"}
	}
	schema := f.socialOAuth.schema
	history := migrationHistory{namespace: oauthFirstPasswordRPHistory, owners: map[migrations.Version]ModuleID{}}
	// Each native step forms a separate transactional Reference command
	// batch. Expansion and later validation never share the metadata lock.
	for _, step := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{oauthpg.ProviderAuthorityMigrationSource{Schema: schema, Version: 1}, migrationGuard{version: 1, schema: schema, tables: []string{"provider_authorities"}}},
		{oauthpg.ReauthenticationMigrationSource{Schema: schema, Version: 2, ValidationVersion: 3}, migrationGuard{version: 2, schema: schema, tables: []string{"reauthentication_records"}}},
		{oauthpg.ReauthenticationConsumptionMigrationSource{Schema: schema, Version: 4, ValidationVersion: 5}, migrationGuard{
			version: 4, schema: schema, columns: []string{"reauthentication_records.origin_transaction_id", "reauthentication_records.consumed_command_id"},
			functions: []string{"guard_reauthentication_consumption"}, constraints: []string{"reauthentication_records.reauthentication_consumption_complete"},
		}},
	} {
		if err := appendEnterpriseMigration(ctx, &history, "identity/oauth/postgres", step.source, step.guard); err != nil {
			return nil, err
		}
	}
	// This replaces only the classifier in the live owner guard, after all
	// other selected guard migrations. The existing function is not a new
	// object, so it must not be used as an unowned-schema collision guard.
	const guardVersion = 2416
	guard, err := (kernel.OAuthReauthenticationPreparationErasureMigrationSource{Base: fixedMigrationSource(catalog[0].history), Version: guardVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history, migrationHistory{
		namespace: oauthFirstPasswordKernelHistory, history: guard[len(guard)-1:],
		owners: map[migrations.Version]ModuleID{guardVersion: "identity/postgres"},
	}), nil
}

func (s StoreSet) requireOAuthFirstPasswordMigrations(ctx context.Context) error {
	selected, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/postgres", "identity/oauth/postgres", "identity/password/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 3 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	selected = slices.DeleteFunc(slices.Clone(selected), func(h migrationHistory) bool {
		return h.namespace != oauthFirstPasswordRPHistory && h.namespace != "identity_password"
	})
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return s.requireOAuthFirstPasswordPreparationGuard(ctx)
}

// An applied migration row does not establish that the current physical guard
// still carries the selected prepared-command classifier.
func (s StoreSet) requireOAuthFirstPasswordPreparationGuard(ctx context.Context) error {
	if s.state.features.oauthFirstPassword == nil {
		return nil
	}
	var present bool
	if err := s.state.pool.Raw().QueryRow(ctx, oauthFirstPasswordPreparationGuardSQL).Scan(&present); err != nil {
		return checkFailure(ctx, err)
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

// #nosec G101 -- a catalog guard query, not a credential.
const oauthFirstPasswordPreparationGuardSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands')
   AND t.tgname='identity_command_preparation_immutable'
   AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_command_preparation()')
   AND t.tgenabled IN('O','A') AND NOT t.tgisinternal AND t.tgtype=19 AND t.tgnargs=0
   AND p.proowner=c.relowner AND NOT p.prosecdef
   AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
   AND strpos(p.prosrc, 'OR (OLD.purpose IN(''identity.oauth.reauthentication-start'',''identity.oauth.reauthenticate'') AND coalesce(OLD.preparation_profile IN(3,4),false))')>0)`
