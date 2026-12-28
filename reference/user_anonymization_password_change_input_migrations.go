package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordChangeInputIndexNamespace is the shared native
// origin-index ledger. Input and output use the same physical index and history.
const UserAnonymizationPasswordChangeInputIndexNamespace = UserAnonymizationPasswordChangeOutputIndexNamespace

// UserAnonymizationPasswordChangeInputMigrationSource returns the selected
// concurrent origin index for input disposal or retained input history. Apply
// the Reference transactional plan first, then use the native PostgreSQL
// runner in UserAnonymizationPasswordChangeInputIndexNamespace. An installed
// index from output dispatch must not be installed under a second namespace.
func (s StoreSet) UserAnonymizationPasswordChangeInputMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.passwordChangeInputHistory {
		return nil, identity.UnavailableError{}
	}
	return passwordChangeOutputIndexSource{}, nil
}

func (s StoreSet) userAnonymizationPasswordChangeInputMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	// Expiry input erasure needs the shared guard split, so it selects this
	// metadata-only prefix too.
	if !n.passwordChangeInputHistory && !n.signupInputHistory && !n.passwordChangeUnclaimedHistory && !n.passwordChangeInputObservationHistory && n.mfaCompletion == nil && !n.eraseExpiredRequestInputs {
		return catalog, nil
	}
	const first migrations.Version = 5200
	base := kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: first, ValidationVersion: first + 1}
	var source migrations.Source = kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: first + 2}
	size := 3
	owners := map[migrations.Version]ModuleID{first: "identity/postgres", first + 1: "identity/postgres", first + 2: "identity/postgres"}
	guards := []migrationGuard{
		{version: first, schema: "identity", columns: []string{"request_key_mappings.request_preparation_erased_by"}, constraints: []string{"request_key_mappings.identity_request_preparation_disposition_shape"}},
		{version: first + 2, schema: "identity", functions: []string{"guard_password_change_input_disposition"}},
	}
	if n.signupInputHistory {
		const signup = first + 3
		source = kernel.UserAnonymizeSignupInputMigrationSource{Base: source, Version: signup}
		size++
		owners[signup] = "identity/postgres"
		guards = append(guards, migrationGuard{version: signup, schema: "identity",
			columns:     []string{"request_key_mappings.signup_input_recovery_ciphertext"},
			constraints: []string{"request_key_mappings.identity_signup_input_recovery_shape"},
			functions:   []string{"guard_signup_input_disposition"},
		})
	}
	full, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	history := full[len(full)-size:]
	changeOnly := history[:3]
	if n.mfaCompletion != nil {
		// MFA keyed inputs extend the split guard at a fixed version, whether
		// or not signup input history is selected.
		const mfaInput = first + 10
		steps, err := (kernel.UserAnonymizeMFARequestInputMigrationSource{Version: mfaInput, ValidationVersion: mfaInput + 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		retired, err := (kernel.UserAnonymizeMFARetiredRequestInputMigrationSource{Version: mfaInput + 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		steps = append(steps, retired...)
		history = append(append([]migrations.Migration(nil), history...), steps...)
		owners[mfaInput], owners[mfaInput+1], owners[mfaInput+2] = "identity/postgres", "identity/postgres", "identity/postgres"
		guards = append(guards, migrationGuard{version: mfaInput, schema: "identity",
			columns:     []string{"identity_command_id_claims.mfa_preparation_retired_by"},
			constraints: []string{"identity_command_id_claims.identity_mfa_preparation_retirement_shape"},
			functions:   []string{"guard_mfa_request_input_disposition", "guard_mfa_preparation_retirement", "mfa_unclaimed_preparation_admitted", "require_mfa_unclaimed_preparation_erased"}})
		guards = append(guards, migrationGuard{version: mfaInput + 2, schema: "identity", functions: []string{"mfa_retired_preparation_admitted"}})
	}
	disposition := migrationHistory{
		namespace: requestPreparationDispositionNamespace,
		history:   history,
		owners:    owners,
		guards:    guards,
	}
	if n.signupInputHistory {
		if disposition.variants, err = signupInputVariants(ctx, history, changeOnly, n.mfaCompletion != nil); err != nil {
			return nil, err
		}
	}
	return append(catalog, disposition), nil
}

// signupInputVariants accepts the two shared ledgers that hold signup input
// other than at its canonical place: the original signup input step at 5203,
// recorded by databases that installed it before the composing form, and a
// ledger that installed MFA input first, after which signup input is
// installed at 5213. Every other shared ledger is still refused.
func signupInputVariants(ctx context.Context, canonical, changeOnly []migrations.Migration, mfa bool) ([]migrationVariant, error) {
	const signup, late migrations.Version = 5203, 5213
	at := slices.IndexFunc(canonical, func(m migrations.Migration) bool { return m.Version() == signup })
	if at != len(changeOnly) {
		return nil, identity.UnavailableError{}
	}
	legacy, err := kernel.UserAnonymizeSignupInputLegacyStep(ctx, signup)
	if err != nil {
		return nil, err
	}
	original := slices.Clone(canonical)
	original[at] = legacy
	variants := []migrationVariant{{steps: original, held: at + 1}}
	if !mfa {
		return variants, nil
	}
	steps, err := (kernel.UserAnonymizeSignupInputMigrationSource{Base: fixedMigrationSource(changeOnly), Version: late}).Load(ctx)
	if err != nil {
		return nil, err
	}
	mfaFirst := append(slices.Concat(changeOnly, canonical[at+1:]), steps[len(steps)-1])
	return append(variants, migrationVariant{steps: mfaFirst, held: at + 1,
		remap: map[migrations.Version]migrations.Version{signup: late}}), nil
}

func (s StoreSet) requireUserAnonymizationSignupInputStorage(ctx context.Context) error {
	// The native CHECK is deliberately installed NOT VALID. PostgreSQL still
	// enforces it on new writes; startup must not wait for a historical scan.
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND a.attname='signup_input_recovery_ciphertext' AND NOT a.attisdropped AND a.atttypid='pg_catalog.bytea'::pg_catalog.regtype)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND c.contype='c' AND c.conname='identity_signup_input_recovery_shape')
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=19 AND t.tgconstraint=0
  AND t.tgname='request_key_mapping_signup_guard' AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_signup_input_disposition()'))`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	// A database adopted with the original signup input step may have lost
	// the route exclusions of input dispositions installed before it; such a
	// database is refused, naming the routes, rather than served.
	return kernel.RequireRequestPreparationExclusions(ctx, s.state.pool)
}

func (s StoreSet) requireUserAnonymizationPasswordChangeInputStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND c.contype='c' AND c.convalidated AND c.conname='identity_request_preparation_disposition_shape')
 AND (SELECT count(*)=4 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
  AND t.tgname IN ('request_key_mapping_immutable','request_key_mapping_preparation_insert_guard',
  'request_key_mapping_preparation_guard','request_key_mapping_password_change_guard'))`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
