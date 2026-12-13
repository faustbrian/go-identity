package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	mfaContinuationScopeHistoryNamespace = "identity_mfa_scope_erasure"
	mfaContinuationScopeExpansionVersion = migrations.Version(1600)
	mfaContinuationScopeIndexVersion     = migrations.Version(1601)
)

// UserAnonymizationMFAContinuationScopeIndexNamespace is the stable ledger
// for the required nontransactional scope-erasure index.
const UserAnonymizationMFAContinuationScopeIndexNamespace = "identity_mfa_scope_erasure_index"

func loadMFAContinuationScopeMigrations(ctx context.Context) ([]migrations.Migration, error) {
	// Use the original native continuation predecessor to construct the suffix.
	// Its existing ledger is unchanged, regardless of optional MFA features.
	base := mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}
	history, err := (mfapg.UserAnonymizeContinuationScopeMigrationSource{
		Base: base, Version: mfaContinuationScopeExpansionVersion, IndexVersion: mfaContinuationScopeIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return history[len(history)-2:], nil
}

type mfaContinuationScopeIndexSource struct{}

func (mfaContinuationScopeIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := loadMFAContinuationScopeMigrations(ctx)
	if err != nil {
		return nil, err
	}
	return history[1:], nil
}

// UserAnonymizationMFAContinuationScopeIndexMigrationSource exposes only the
// concurrent index for selected or retained history. Apply the transactional
// Reference expansion first, then run this source under its native namespace.
func (s StoreSet) UserAnonymizationMFAContinuationScopeIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	graph := s.state.features
	if s.state.closed || graph == nil || graph.userAnonymization == nil || !graph.userAnonymization.mfaContinuationScopeHistory {
		return nil, identity.UnavailableError{}
	}
	return mfaContinuationScopeIndexSource{}, nil
}

func (s StoreSet) userAnonymizationMFAContinuationScopeMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.mfaContinuationScopeHistory {
		return catalog, nil
	}
	history, err := loadMFAContinuationScopeMigrations(ctx)
	if err != nil {
		return nil, err
	}
	const owner ModuleID = "identity/mfa/postgres"
	return append(catalog,
		migrationHistory{
			namespace: mfaContinuationScopeHistoryNamespace, history: history[:1],
			owners: map[migrations.Version]ModuleID{mfaContinuationScopeExpansionVersion: owner},
			guards: []migrationGuard{{version: mfaContinuationScopeExpansionVersion, schema: "identity_mfa",
				columns:   []string{"continuations.scope_erased_cascade_id", "continuations.scope_erased_generation", "continuations.scope_erased_primary_digest"},
				functions: []string{"continuation_scope_erasure_guard_v1"}}},
		},
		migrationHistory{
			namespace: UserAnonymizationMFAContinuationScopeIndexNamespace, history: history[1:], nativeOnly: true, nativeAfterReference: true,
			owners: map[migrations.Version]ModuleID{mfaContinuationScopeIndexVersion: owner},
			guards: []migrationGuard{{version: mfaContinuationScopeIndexVersion, schema: "identity_mfa", tables: []string{"mfa_continuation_scope_by_user"}}},
		}), nil
}

func (s StoreSet) requireUserAnonymizationMFAContinuationScopeStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, mfaContinuationScopeStorageReadySQL).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// An applied ledger alone does not establish that the nullable representation,
// immutable custody guards and concurrent index are still present and live.
const mfaContinuationScopeStorageReadySQL = `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('identity_mfa.mfa_continuation_scope_by_user')
  AND i.indrelid=pg_catalog.to_regclass('identity_mfa.continuations') AND i.indisvalid AND i.indisready AND i.indislive
  AND pg_catalog.pg_get_indexdef(i.indexrelid)='CREATE INDEX mfa_continuation_scope_by_user ON identity_mfa.continuations USING btree (tenant_id, user_id, continuation_id) WHERE (original_scope IS NOT NULL)')
 AND NOT EXISTS (SELECT 1 FROM (VALUES ('original_scope','bytea'),('scope_erased_cascade_id','text'),
   ('scope_erased_generation','identity.version'),('scope_erased_primary_digest','bytea')) p(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
   WHERE a.attrelid=pg_catalog.to_regclass('identity_mfa.continuations') AND a.attname=p.name
   AND a.attnum>0 AND NOT a.attisdropped AND NOT a.attnotnull AND a.atttypid=pg_catalog.to_regtype(p.kind)))
 AND NOT EXISTS (SELECT 1 FROM (VALUES ('mfa_continuation_scope_erasure_guard',31),('mfa_continuation_scope_erasure_no_truncate',34)) p(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('identity_mfa.continuations') AND t.tgname=p.name
   AND t.tgtype=p.kind AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0
   AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0
   AND t.tgfoid=pg_catalog.to_regprocedure('identity_mfa.continuation_scope_erasure_guard_v1()')))`
