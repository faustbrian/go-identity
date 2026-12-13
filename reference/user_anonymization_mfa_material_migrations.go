package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	mfaMaterialHistoryNamespace = "identity_mfa_material_disposition"
	mfaOutputHistoryNamespace   = "identity_mfa_output_disposition"
	mfaMaterialHistoryFirst     = migrations.Version(1610)
	mfaOutputHistoryFirst       = migrations.Version(3700)
)

func (s StoreSet) userAnonymizationMFAMaterialMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || !n.mfaMaterialCleanupHistory {
		return catalog, nil
	}
	// Use a stable native predecessor to build the new suffixes. The actual
	// selected MFA ledgers already carry their own immutable histories.
	base := mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{
		Base: mfapg.MigrationSource{Version: 1}, Version: 2,
	}, Version: 3}
	first := mfaMaterialHistoryFirst
	page := migrationHistory{namespace: mfaMaterialHistoryNamespace, owners: make(map[migrations.Version]ModuleID)}
	for offset, step := range []struct {
		source migrations.Source
		guard  string
	}{
		{mfapg.UserAnonymizeTOTPVerificationErasureMigrationSource{Base: base, Version: first}, "totp_verification_erasure_guard_v1"},
		{mfapg.UserAnonymizeOTPVerificationErasureMigrationSource{Base: base, Version: first + 1}, "otp_verification_erasure_guard_v1"},
		{mfapg.UserAnonymizeRecoveryCodeErasureMigrationSource{Base: base, Version: first + 2}, "recovery_code_erasure_guard_v1"},
	} {
		history, err := step.source.Load(ctx)
		if err != nil {
			return nil, err
		}
		v := first + migrations.Version(offset)
		page.history = append(page.history, history[len(history)-1])
		page.owners[v] = "identity/mfa/postgres"
		page.guards = append(page.guards, migrationGuard{version: v, schema: "identity_mfa", functions: []string{step.guard}})
	}
	first = mfaOutputHistoryFirst
	output := migrationHistory{namespace: mfaOutputHistoryNamespace, owners: make(map[migrations.Version]ModuleID)}
	type outputHistory struct {
		source migrations.Source
		marker string
	}
	outputs := []outputHistory{
		{kernel.UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: first, ValidationVersion: first + 1}, "totp_enrollment"},
		{kernel.UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: first + 2, ValidationVersion: first + 3}, "otp_enrollment"},
		{kernel.UserAnonymizeRecoveryRegenerationOutputMigrationSource{Version: first + 4, ValidationVersion: first + 5}, "recovery_regeneration"},
	}
	if replacement := n.mfaReplacementOutputCleanup; replacement != nil && !replacement.UseInstalledOutputHistory {
		outputs = append(outputs,
			outputHistory{kernel.UserAnonymizeTOTPReplacementOutputNumericMigrationSource{Version: first + 6, ValidationVersion: first + 7}, "totp_replacement"},
			outputHistory{kernel.UserAnonymizeOTPReplacementOutputMigrationSource{Version: first + 8, ValidationVersion: first + 9}, "otp_replacement"})
	}
	for offset, step := range outputs {
		history, err := step.source.Load(ctx)
		if err != nil {
			return nil, err
		}
		v := first + 2*migrations.Version(offset)
		output.history = append(output.history, history...)
		output.owners[v], output.owners[v+1] = "identity/postgres", "identity/postgres"
		output.guards = append(output.guards, migrationGuard{version: v, schema: "identity",
			columns:   []string{"commands." + step.marker + "_output_erased_cascade_id", "commands." + step.marker + "_output_erased_generation"},
			functions: []string{"guard_" + step.marker + "_output_disposition"},
		})
	}
	return append(catalog, page, output), nil
}

func (s StoreSet) requireUserAnonymizationMFAMaterialStorage(ctx context.Context) error {
	var ready bool
	replacement := s.state.features.userAnonymization.mfaReplacementOutputCleanup != nil
	if err := s.state.pool.Raw().QueryRow(ctx, mfaMaterialStorageReadySQL, replacement).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// Both active and retained graphs rely on nullable material and live native
// guards. A ledger entry alone cannot establish that the guards still exist.
const mfaMaterialStorageReadySQL = `WITH nullable(rel,col) AS (VALUES
 ('identity_mfa.factor_verifications','record'),('identity_mfa.otp_factor_verifications','record'),
 ('identity_mfa.recovery_codes','digest')),
 outputs(family) AS (
 VALUES ('totp_enrollment'),('otp_enrollment'),('recovery_regeneration')
 UNION ALL SELECT family FROM (VALUES ('totp_replacement'),('otp_replacement')) AS r(family) WHERE $1::boolean),
 guards(rel,name,fun,kind) AS (
 VALUES
 ('identity_mfa.factor_verifications','mfa_totp_verification_erasure_guard','identity_mfa.totp_verification_erasure_guard_v1()',31),
 ('identity_mfa.factor_verifications','mfa_totp_verification_erasure_no_truncate','identity_mfa.totp_verification_erasure_guard_v1()',34),
 ('identity_mfa.otp_factor_verifications','mfa_otp_verification_erasure_guard','identity_mfa.otp_verification_erasure_guard_v1()',31),
 ('identity_mfa.otp_factor_verifications','mfa_otp_verification_erasure_no_truncate','identity_mfa.otp_verification_erasure_guard_v1()',34),
 ('identity_mfa.recovery_codes','mfa_recovery_code_erasure_guard','identity_mfa.recovery_code_erasure_guard_v1()',23),
 ('identity_mfa.recovery_sets','mfa_recovery_set_erasure_guard','identity_mfa.recovery_set_erasure_guard_v1()',19),
 ('identity.commands','identity_command_preparation_immutable','identity.guard_command_preparation()',19)
 UNION ALL SELECT 'identity.commands','identity_'||family||'_output_disposition_'||op,
 'identity.guard_'||family||'_output_disposition()',kind
 FROM outputs CROSS JOIN (VALUES ('insert',7),('update',19)) o(op,kind))
 SELECT NOT EXISTS (SELECT 1 FROM nullable n WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass(n.rel) AND a.attname=n.col
   AND a.attnum>0 AND NOT a.attisdropped AND NOT a.attnotnull AND a.atttypid='bytea'::regtype))
 AND NOT EXISTS (SELECT 1 FROM guards g WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass(g.rel) AND t.tgname=g.name
   AND t.tgfoid=pg_catalog.to_regprocedure(g.fun) AND t.tgtype=g.kind AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')))
 AND NOT EXISTS (SELECT 1 FROM outputs o WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.commands')
   AND c.conname='identity_'||o.family||'_output_disposition_shape' AND c.contype='c' AND c.convalidated))`
