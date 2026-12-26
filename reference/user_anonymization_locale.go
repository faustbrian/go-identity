package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const userAnonymizationLocalePreferenceNamespace = "identity_i18n_user_anonymization"

// UserAnonymizationLocalePreferenceIndexNamespace owns the concurrent native
// index, separately from the Reference transactional locale history.
const UserAnonymizationLocalePreferenceIndexNamespace = "identity_i18n_user_anonymization_index"

// UserAnonymizationLocalePreferenceConfig selects the independent signed
// evidence keys owned by identity/i18n. The store copies the key map; retain
// historical keys while their original checkpoints need to remain readable.
type UserAnonymizationLocalePreferenceConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// EnableOwnerApplication selects separate recording of the original
	// native receipt. Contribute never records it implicitly.
	EnableOwnerApplication bool
}

// UserAnonymizationLocalePreferenceWorker borrows the initialized primary
// graph. It owns no background work and does not settle the account.
type UserAnonymizationLocalePreferenceWorker struct{ service UserAnonymizationService }

// UserAnonymizationLocalePreferences returns the explicitly selected Go
// worker. It cannot run until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationLocalePreferences() (*UserAnonymizationLocalePreferenceWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.localePreferences == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationLocalePreferenceWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Contribute erases a bounded batch for the original scope from trusted
// dispatch. Native storage checks current holds and commits its sole signed
// acknowledgement with the final mutation, not with a partial batch.
func (w *UserAnonymizationLocalePreferenceWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (i18npg.PreferenceAnonymizationResult, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return i18npg.PreferenceAnonymizationResult{}, err
	}
	defer done()
	return native.Contribute(call, scope, limit)
}

// AcknowledgementStatus authenticates the original durable acknowledgement
// for the exact trusted scope, without repeating cleanup or signing.
func (w *UserAnonymizationLocalePreferenceWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, native, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return native.Status(call, scope)
}

// ApplyToOwner records the original signed receipt for this exact scope.
// The owner borrows the native receipt store within its own transaction;
// this call neither erases additional data nor finalizes the account.
func (w *UserAnonymizationLocalePreferenceWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeLocale, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeLocale{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationLocalePreferenceWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeLocale, error) {
	call, done, application, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeLocale{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(application.Status(call, scope))
}

func (w *UserAnonymizationLocalePreferenceWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *kernel.UserAnonymizeLocaleApplication, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.localeApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.localeApplication, nil
}

func (w *UserAnonymizationLocalePreferenceWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *i18npg.UserAnonymizePreferenceContributor, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.localePreferences == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.localePreferences, nil
}

func localeAnonymizationMigrations(ctx context.Context) ([]migrations.Migration, error) {
	return (i18npg.UserAnonymizePreferenceMigrationSource{AddVersion: 1, ValidateVersion: 2, CutoverVersion: 3, IndexVersion: 4}).Load(ctx)
}

type localeAnonymizationIndexHistory struct{}

func (localeAnonymizationIndexHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := localeAnonymizationMigrations(ctx)
	if err != nil {
		return nil, err
	}
	return steps[len(steps)-1:], nil
}

// UserAnonymizationLocalePreferenceMigrationSource exposes only the native
// concurrent index. Apply the Reference transactional history first and then
// run this source in UserAnonymizationLocalePreferenceIndexNamespace.
func (s StoreSet) UserAnonymizationLocalePreferenceMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.localePreferenceHistory {
		return nil, identity.UnavailableError{}
	}
	return localeAnonymizationIndexHistory{}, nil
}

func (s StoreSet) userAnonymizationLocalePreferenceMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.localePreferenceHistory {
		return catalog, nil
	}
	const owner ModuleID = "identity/i18n"
	const schema = "identity_i18n"
	steps, err := localeAnonymizationMigrations(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: userAnonymizationLocalePreferenceNamespace, history: steps[:len(steps)-1],
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner, 3: owner},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"user_anonymize_preferences"}, columns: []string{"preference_updates.erased"}}},
	}, migrationHistory{
		namespace: UserAnonymizationLocalePreferenceIndexNamespace, history: steps[len(steps)-1:],
		owners: map[migrations.Version]ModuleID{4: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 4, schema: schema, tables: []string{"preference_updates_live_payload_subject_idx"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationLocalePreferenceStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, userAnonymizationLocalePreferenceStorageSQL).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// Ledger presence is insufficient after an interrupted or displaced native
// index. The partial checkpoint seek keeps late history batches bounded.
const userAnonymizationLocalePreferenceStorageSQL = `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('identity_i18n.user_anonymize_preferences') AND relkind='r')
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_index i
   JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
   JOIN pg_catalog.pg_am am ON am.oid=k.relam AND am.amname='btree'
   WHERE i.indexrelid=pg_catalog.to_regclass('identity_i18n.preference_updates_live_payload_subject_idx')
     AND i.indrelid=pg_catalog.to_regclass('identity_i18n.preference_updates')
     AND i.indisvalid AND i.indisready AND i.indnkeyatts=3 AND i.indnatts=3
     AND pg_catalog.pg_get_indexdef(i.indexrelid,1,false)='tenant_id'
     AND pg_catalog.pg_get_indexdef(i.indexrelid,2,false)='subject_id'
     AND pg_catalog.pg_get_indexdef(i.indexrelid,3,false)='checkpoint'
     AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='(NOT erased)')`
