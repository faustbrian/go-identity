package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordChangeOutputIndexNamespace is the separate native
// migration namespace for the concurrent password-change origin index.
const UserAnonymizationPasswordChangeOutputIndexNamespace = "identity_pw_change_anonymization_origin"

const passwordChangeOutputIndexVersion migrations.Version = 51

type passwordChangeOutputIndexSource struct{}

func (passwordChangeOutputIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (passwordpg.UserAnonymizePasswordChangeOriginsMigrationSource{
		Base: passwordpg.MigrationSource{}, Version: passwordChangeOutputIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Prior native steps are managed by Reference's transactional histories.
	return history[len(history)-1:], nil
}

// UserAnonymizationPasswordChangeOutputMigrationSource returns the selected
// concurrent index. Apply the Reference transactional plan first, then run this
// source in UserAnonymizationPasswordChangeOutputIndexNamespace with the native
// runner. Selecting retained history also exposes this migration source.
func (s StoreSet) UserAnonymizationPasswordChangeOutputMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.passwordChangeOutputHistory {
		return nil, identity.UnavailableError{}
	}
	return passwordChangeOutputIndexSource{}, nil
}

func (s StoreSet) userAnonymizationPasswordChangeOutputMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	changeHistory := n.passwordChangeOutputHistory || n.passwordChangeAbortedCustodyHistory
	if !n.signupOutputHistory && !changeHistory && !n.passwordResetOutputHistory && !n.phoneResetOutputHistory && !n.resetRequestOutputHistory {
		return catalog, nil
	}
	signup, err := (kernel.UserAnonymizeSignupOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	const owner ModuleID = "identity/postgres"
	output := migrationHistory{
		namespace: "identity_user_anonymization_password_outputs", history: signup,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 1, schema: "identity", columns: []string{"commands.signup_output_erased_cascade_id", "commands.signup_output_erased_generation"},
			constraints: []string{"commands.identity_signup_output_disposition_shape"}, functions: []string{"guard_signup_output_disposition"}}},
	}
	if !changeHistory && !n.passwordResetOutputHistory && !n.phoneResetOutputHistory && !n.resetRequestOutputHistory {
		if output.variants, err = passwordOutputLegacyVariants(ctx, output.history); err != nil {
			return nil, err
		}
		return append(catalog, output), nil
	}
	change, err := (kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil {
		return nil, err
	}
	output.history = append(output.history, change...)
	output.owners[3], output.owners[4] = owner, owner
	output.guards = append(output.guards, migrationGuard{version: 3, schema: "identity", columns: []string{"commands.password_change_output_erased_cascade_id", "commands.password_change_output_erased_generation"},
		constraints: []string{"commands.identity_password_change_output_disposition_shape"}, functions: []string{"guard_password_change_output_disposition"}})
	if n.passwordResetOutputHistory || n.phoneResetOutputHistory || n.resetRequestOutputHistory {
		reset, err := (kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 5, ValidationVersion: 6}).Load(ctx)
		if err != nil {
			return nil, err
		}
		output.history = append(output.history, reset...)
		output.owners[5], output.owners[6] = owner, owner
		output.guards = append(output.guards, migrationGuard{version: 5, schema: "identity", columns: []string{
			"commands.password_reset_output_erased_cascade_id", "commands.password_reset_output_erased_generation",
		}, constraints: []string{"commands.identity_password_reset_output_disposition_shape"}, functions: []string{"guard_password_reset_output_disposition"}})
	}
	// Retain the complete preparation-trigger predecessor before the reset
	// request guard is ever installed. Selecting the phone worker later may
	// install its index, but must never replace the reset request exception.
	if n.phoneResetOutputHistory || n.resetRequestOutputHistory {
		phone, err := (kernel.UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 7, ValidationVersion: 8}).Load(ctx)
		if err != nil {
			return nil, err
		}
		output.history = append(output.history, phone...)
		output.owners[7], output.owners[8] = owner, owner
		output.guards = append(output.guards, migrationGuard{version: 8, schema: "identity",
			constraints: []string{"commands.identity_password_reset_output_disposition_shape"}, constraintValue: "identity.phone.password-reset-complete"})
	}
	if output.variants, err = passwordOutputLegacyVariants(ctx, output.history); err != nil {
		return nil, err
	}
	catalog = append(catalog, output)
	if n.passwordChangeOutputDurableHistory {
		progress, err := (kernel.UserAnonymizePasswordChangeOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_user_anonymization_pw_change_progress", history: progress,
			owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"user_anonymize_consumers.password_change_output_after", "user_anonymize_consumers.password_change_output_exhausted", "user_anonymize_consumers.password_change_output_updated_at"},
				constraints: []string{"user_anonymize_consumers.identity_password_change_output_progress_shape"}, functions: []string{"guard_password_change_output_progress"}}},
		})
	}
	if n.passwordResetOutputDurableHistory {
		progress, err := (kernel.UserAnonymizePasswordResetCompletionOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_user_anonymization_pw_reset_progress", history: progress,
			owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"user_anonymize_consumers.password_reset_completion_output_after", "user_anonymize_consumers.password_reset_completion_output_exhausted", "user_anonymize_consumers.password_reset_completion_output_updated_at"},
				constraints: []string{"user_anonymize_consumers.identity_password_reset_completion_output_progress_shape"}, functions: []string{"guard_password_reset_completion_output_progress"}}},
		})
	}
	if n.phoneResetOutputDurableHistory {
		progress, err := (kernel.UserAnonymizePhoneResetCompletionOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_user_anonymization_ph_reset_progress", history: progress,
			owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"user_anonymize_consumers.phone_reset_completion_output_after", "user_anonymize_consumers.phone_reset_completion_output_exhausted", "user_anonymize_consumers.phone_reset_completion_output_updated_at"},
				constraints: []string{"user_anonymize_consumers.identity_phone_reset_completion_output_progress_shape"}, functions: []string{"guard_phone_reset_completion_output_progress"}}},
		})
	}
	if n.passwordChangeOutputHistory {
		catalog, err = s.userAnonymizationPasswordChangeOriginMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if n.passwordResetOutputHistory {
		catalog, err = userAnonymizationPasswordResetOutputIndexCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if n.phoneResetOutputHistory {
		catalog, err = userAnonymizationPhoneResetOutputIndexCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if n.resetRequestOutputDurableHistory {
		progress, err := (kernel.UserAnonymizePasswordResetRequestOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_user_anonymization_reset_req_progress", history: progress,
			owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"user_anonymize_consumers.password_reset_request_output_after", "user_anonymize_consumers.password_reset_request_output_exhausted", "user_anonymize_consumers.password_reset_request_output_updated_at"},
				constraints: []string{"user_anonymize_consumers.identity_password_reset_request_output_progress_shape"}, functions: []string{"guard_password_reset_request_output_progress"}}},
		})
	}
	if n.phoneResetRequestOutputDurableHistory {
		progress, err := (kernel.UserAnonymizePhoneResetRequestOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: "identity_user_anon_phone_reset_req_progress", history: progress,
			owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
			guards: []migrationGuard{{version: 1, schema: "identity",
				columns:     []string{"user_anonymize_consumers.phone_reset_request_output_after", "user_anonymize_consumers.phone_reset_request_output_exhausted", "user_anonymize_consumers.phone_reset_request_output_updated_at"},
				constraints: []string{"user_anonymize_consumers.identity_phone_reset_request_output_progress_shape"}, functions: []string{"guard_phone_reset_request_output_progress"}}},
		})
	}
	return userAnonymizationPasswordResetRequestOutputMigrationCatalog(ctx, catalog, n.resetRequestOutputHistory)
}

func (s StoreSet) userAnonymizationPasswordChangeOriginMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	index, err := (passwordChangeOutputIndexSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasswordChangeOutputIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{passwordChangeOutputIndexVersion: "identity/password/postgres"},
		guards: []migrationGuard{{version: passwordChangeOutputIndexVersion, schema: "identity_password", tables: []string{"replacements_user_anonymize_change_origins"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationSignupOutputStorage(ctx context.Context, enableWorker bool) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 (NOT $1::boolean OR pg_catalog.to_regclass('identity.registration_bindings') IS NOT NULL)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.commands') AND c.convalidated
  AND c.conname='identity_signup_output_disposition_shape')
 AND (SELECT count(*)=3 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgname IN ('identity_command_preparation_immutable','identity_signup_output_disposition_insert',
  'identity_signup_output_disposition_update'))`, enableWorker).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func (s StoreSet) requireUserAnonymizationPasswordChangeOriginStorage(ctx context.Context) error {
	var ready bool
	// Only startup checks this catalog shape. The native reader also validates
	// the exact key order and predicate each time it opens an unheld page.
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.replacements_user_anonymize_change_origins')
  AND i.indrelid=pg_catalog.to_regclass('identity_password.replacements') AND i.indisvalid AND i.indisready AND i.indislive)`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func (s StoreSet) requireUserAnonymizationPasswordChangeOutputStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*)=2 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.commands') AND c.convalidated
  AND c.conname IN ('identity_signup_output_disposition_shape','identity_password_change_output_disposition_shape'))
 AND (SELECT count(*)=5 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgname IN ('identity_command_preparation_immutable','identity_signup_output_disposition_insert',
  'identity_signup_output_disposition_update','identity_password_change_output_disposition_insert',
  'identity_password_change_output_disposition_update'))`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// passwordOutputLegacyVariants accepts a database that installed some of the
// password output dispositions in their original whole-predicate form: the
// first 2k legacy steps followed by the composing remainder, for every k the
// selected history reaches. Validation steps are identical in both forms, so
// a pair stopped after its expansion is covered too. New databases install
// only the composing history, and no legacy step is ever planned: a variant
// resolves only when the ledger already holds its legacy prefix.
func passwordOutputLegacyVariants(ctx context.Context, canonical []migrations.Migration) ([]migrationVariant, error) {
	legacy, err := kernel.UserAnonymizePasswordOutputLegacyLedger(ctx)
	if err != nil {
		return nil, err
	}
	var variants []migrationVariant
	for k := 2; k <= len(canonical) && k <= len(legacy); k += 2 {
		// The variant holds legacy expansion k-1; its validation k is shared.
		variants = append(variants, migrationVariant{steps: append(slices.Clone(legacy[:k]), canonical[k:]...), held: k - 1})
	}
	return variants, nil
}
