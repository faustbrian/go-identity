package reference

import (
	"context"
	"slices"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Select this suffix only after every actual session predecessor. Forward
// expansion/validation/cutover stages retain existing populated histories;
// native sources reject unsupported combined profiles instead of guessing.
func (s StoreSet) trustedDeviceUseMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil {
		return catalog, nil
	}
	schema := s.state.features.migrations.passwordSigninSchema
	selected := s.state.features.passwordTrustedDeviceUse
	if selected == nil && s.state.features.phoneSignin != nil {
		selected = s.state.features.phoneSignin.trustedDeviceUse
	}
	if selected != nil {
		schema = selected.state().base.config.Session.Schema
	} else {
		if schema == "" {
			return catalog, nil
		}
		installed, err := s.trustedDeviceUseMigrationInstalled(ctx, schema)
		if err != nil {
			return nil, err
		}
		if !installed {
			return catalog, nil
		}
	}
	return s.retainedTrustedDeviceUseMigrationCatalog(ctx, catalog, schema)
}

func (s StoreSet) retainedTrustedDeviceUseMigrationCatalog(ctx context.Context, catalog []migrationHistory, schema string) ([]migrationHistory, error) {
	deviceHistory := slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_password_totp_trusted_device" })
	previous, previousContinuation := sessionRecordPredecessors(catalog, schema)
	if !deviceHistory || previous == "" {
		return nil, invalidTrustedDeviceUse()
	}
	device, err := (mfapg.TrustedDeviceUseMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	record, err := (sessionpg.TrustedDeviceRecordMigrationSource{Schema: schema, Version: 1, PreviousConstraint: previous}).Load(ctx)
	if err != nil {
		return nil, err
	}
	issuance, err := (sessionpg.TrustedDeviceCompletionMigrationSource{Schema: schema, Version: 1, PreviousConstraint: sessionIssuancePredecessor(catalog, schema)}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := func(owner ModuleID) map[migrations.Version]ModuleID {
		return map[migrations.Version]ModuleID{1: owner, 2: owner, 3: owner}
	}
	catalog = append(catalog,
		migrationHistory{namespace: "identity_mfa_trusted_device_use", history: device, owners: owners("identity/mfa/postgres"), guards: []migrationGuard{{version: 1, schema: "identity_mfa", constraints: []string{"trusted_devices.mfa_trusted_device_issuing_purpose_v2"}}}},
		migrationHistory{namespace: "identity_session_trusted_device_record", history: record, owners: owners("identity/session/postgres"), guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_trusted_device_v1", "sessions.session_credential_continuation_trusted_device_v1"}}}},
		migrationHistory{namespace: "identity_session_trusted_device_completion", history: issuance, owners: owners("identity/session/postgres"), guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"session_issuances.session_issuances_purpose_device_use_v1"}}}},
	)
	catalog, err = s.withMFAClockLeadSuccessor(ctx, catalog, schema, "identity_session_trusted_device_record", func() ([]migrations.Migration, error) {
		return (sessionpg.TrustedDeviceRecordMigrationSource{Schema: schema, Version: 1, PreviousConstraint: "session_record_binding_clock_lead_v1", PreviousContinuation: previousContinuation}).Load(ctx)
	})
	if err != nil {
		return nil, err
	}
	return s.trustedDeviceUseCounterMigrationCatalog(ctx, catalog)
}

// Native go-migrations namespaces own public.golib_migrations_<namespace>
// (postgres.ForNamespace). An existing ledger or unique expansion object keeps
// every suffix in compatibility discovery after runtime use is switched off.
// This retains storage only; it never constructs or selects an operation owner.
func (s StoreSet) trustedDeviceUseMigrationInstalled(ctx context.Context, schema string) (bool, error) {
	if s.state.pool == nil || s.state.pool.Raw() == nil {
		return false, nil
	}
	ledgers := []string{
		"golib_migrations_identity_mfa_trusted_device_use",
		"golib_migrations_identity_session_trusted_device_record",
		"golib_migrations_identity_session_trusted_device_completion",
		"golib_migrations_identity_mfa_trusted_device_use_counters",
	}
	constraints := []string{
		"trusted_devices.mfa_trusted_device_issuing_purpose_v2",
		"sessions.session_record_binding_trusted_device_v1",
		"sessions.session_credential_continuation_trusted_device_v1",
		"session_issuances.session_issuances_purpose_device_use_v1",
		"counter_windows.counter_windows_trusted_device_use_v1",
		"counter_snapshots.counter_snapshots_trusted_device_use_v1",
	}
	var installed bool
	err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=ANY($1::text[]))
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY($2::text[]) AND (c.relname::text||'.'||k.conname::text)=ANY($3::text[]))`, ledgers, []string{schema, s.state.config.Schema, "identity_mfa"}, constraints).Scan(&installed)
	return installed, err
}
