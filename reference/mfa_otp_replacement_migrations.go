package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// MFAOTPReplacementIndexNamespace is the permanent ledger for concurrent
// indexes required before native OTP replacement is ready.
const MFAOTPReplacementIndexNamespace = "identity_mfa_otp_replacement_indexes"

// MFAOTPReplacementBindingNamespace is the permanent ledger of the trigger
// that keeps an OTP factor's replacement binding immutable.
const MFAOTPReplacementBindingNamespace = "identity_mfa_otp_replacement_binding"

func appendMFAOTPReplacementFactorHistory(ctx context.Context, catalog []migrationHistory, index int) ([]migrationHistory, error) {
	h := &catalog[index]
	source := mfapg.OTPReplacementMigrationSource{
		Base: fixedMigrationSource(h.history), Version: 21, ValidationVersion: 22,
		PendingReplacementIndexVersion: 23, OTPPendingExpiryIndexVersion: 24, TOTPPendingExpiryIndexVersion: 25,
	}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	const indexCount = 3
	split := len(steps) - indexCount
	h.history = steps[:split:split]
	h.owners[21], h.owners[22] = "identity/mfa/postgres", "identity/mfa/postgres"
	h.guards = append(h.guards, migrationGuard{version: 21, schema: "identity_mfa",
		columns:     []string{"otp_factors.replaces_factor_id", "otp_factors.replaces_version", "otp_factor_update_effects.replacement_factor_id"},
		constraints: []string{"otp_factors.otp_replacement_binding", "otp_factor_update_effects.otp_factor_update_replacement_target"},
	})
	// The anonymization worker routes a pending OTP confirmation by its
	// factor's replacement binding; this ledger makes that binding immutable.
	guarded, err := (mfapg.OTPReplacementBindingGuardMigrationSource{Base: fixedMigrationSource(h.history), Version: 42}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{
		namespace: MFAOTPReplacementBindingNamespace, history: guarded[len(guarded)-1:],
		owners: map[migrations.Version]ModuleID{42: "identity/mfa/postgres"},
		guards: []migrationGuard{{version: 42, schema: "identity_mfa", functions: []string{"guard_otp_replacement_binding"},
			triggers: []migrationTrigger{{table: "otp_factors", name: "otp_replacement_binding_immutable", function: "guard_otp_replacement_binding",
				before: true, row: true, update: true, columns: []string{"replaces_factor_id", "replaces_version", "created_purpose"}}}}},
	})
	return append(catalog, migrationHistory{
		namespace: MFAOTPReplacementIndexNamespace, history: steps[split:], nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{23: "identity/mfa/postgres", 24: "identity/mfa/postgres", 25: "identity/mfa/postgres"},
		guards: []migrationGuard{
			{version: 23, schema: "identity_mfa", tables: []string{"otp_one_pending_replacement"}},
			{version: 24, schema: "identity_mfa", tables: []string{"otp_replacement_pending_user_expiry"}},
			{version: 25, schema: "identity_mfa", tables: []string{"otp_replacement_totp_pending_user_expiry"}},
		},
	}), nil
}

// MFAOTPReplacementIndexMigrations returns the selected immutable index history.
// After applying the transactional Reference plan, run this source through
// the native migrations runner in MFAOTPReplacementIndexNamespace before
// Initialize. The source does not execute SQL or repair an invalid index.
func (s StoreSet) MFAOTPReplacementIndexMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_mfa_otp_replacement"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	features := s.state.features
	if s.state.closed || features == nil || features.mfaOTPEnrollment == nil || features.mfaOTPEnrollment.replacement == nil {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == MFAOTPReplacementIndexNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func (s StoreSet) requireMFAOTPReplacementMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/mfa/postgres", "identity/session/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 2 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	var ready bool
	err = s.state.pool.Raw().QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM (VALUES
  ('identity_mfa.otp_one_pending_replacement','identity_mfa.otp_factors',true),
  ('identity_mfa.otp_replacement_pending_user_expiry','identity_mfa.otp_factors',false),
  ('identity_mfa.otp_replacement_totp_pending_user_expiry','identity_mfa.totp_factors',false)
 ) AS expected(index_name,table_name,is_unique)
 WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass(expected.index_name)
   AND i.indrelid=pg_catalog.to_regclass(expected.table_name)
   AND i.indisvalid AND i.indisready AND i.indislive AND i.indisunique=expected.is_unique))
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.mfa_recovery_dispositions')
   AND c.conname='mfa_recovery_dispositions_purpose_check' AND c.contype='c' AND c.convalidated
   AND position('identity.mfa.otp-verify' IN pg_catalog.pg_get_constraintdef(c.oid))>0)`,
		s.state.features.migrations.passwordSigninSchema).Scan(&ready)
	if err != nil || !ready {
		return checkFailure(ctx, err)
	}
	return nil
}

func (s StoreSet) mfaOTPDispositionRecords(ctx context.Context) ([]migrations.Record, error) {
	if s.state == nil || s.state.pool == nil || s.state.pool.Raw() == nil {
		return nil, identity.UnavailableError{}
	}
	// Use the existing read-only native ledger discovery; it neither prepares
	// a ledger nor adopts schema. Plan/Apply still validate every retained step.
	db := stdlib.OpenDBFromPool(s.state.pool.Raw())
	defer db.Close()
	db.SetMaxOpenConns(1)
	backend, err := migrationdb.New(db)
	if err != nil {
		return nil, err
	}
	owned, err := backend.ForNamespace("identity_mfa_recovery_dispositions")
	if err != nil {
		return nil, err
	}
	return owned.ReadLedger(ctx)
}

func retainMFAOTPDisableHistory(ctx context.Context, catalog []migrationHistory, index int, schema string, records []migrations.Record) ([]migrationHistory, error) {
	h := &catalog[index]
	if h.owners[3] != "" {
		return catalog, nil
	}
	installed := slices.ContainsFunc(records, func(record migrations.Record) bool {
		return record.Kind() == migrations.RecordKindMigration && record.Version() == 3
	})
	if !installed {
		return catalog, nil
	}
	steps, err := (sessionpg.MFADisableSessionMigrationSource{Schema: schema, Version: 3}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Only an actually recorded v3 belongs before published v4. Never turn its
	// optional absence into pending lower-version DDL after replacement.
	position := 0
	for position < len(h.history) && h.history[position].Version() < 3 {
		position++
	}
	history := append([]migrations.Migration(nil), h.history[:position]...)
	history = append(history, steps...)
	h.history = append(history, h.history[position:]...)
	owners := make(map[migrations.Version]ModuleID, len(h.owners)+1)
	for version, owner := range h.owners {
		owners[version] = owner
	}
	owners[3] = "identity/session/postgres"
	h.owners = owners
	return catalog, nil
}
