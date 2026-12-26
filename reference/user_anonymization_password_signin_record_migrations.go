package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type passwordSigninRecordHistoryMode uint8

const (
	passwordSigninRecordPrepare passwordSigninRecordHistoryMode = iota + 1
	passwordSigninRecordCutover
)

const (
	passwordSigninRecordHistoryNamespace = "identity_pw_signin_anonymization"
	passwordSigninRecordAddVersion       = migrations.Version(75)
	passwordSigninRecordIndexVersion     = migrations.Version(78)
)

// UserAnonymizationPasswordSigninRecordIndexNamespace owns the concurrent
// retained sign-in origin index. Apply it through the native migration runner.
const UserAnonymizationPasswordSigninRecordIndexNamespace = "identity_pw_signin_anonymization_origin"

func (c UserAnonymizationConfiguration) passwordSigninRecordHistoryMode() passwordSigninRecordHistoryMode {
	if c.passwordSigninRecordSweepSelected() || c.RetainPasswordSigninRecordSweepHistory {
		return passwordSigninRecordCutover
	}
	if c.PreparePasswordSigninRecordSweepHistory {
		return passwordSigninRecordPrepare
	}
	return 0
}

type passwordSigninRecordIndexSource struct{}

func (passwordSigninRecordIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (passwordpg.UserAnonymizeSigninRecordOriginsMigrationSource{
		Base: passwordpg.MigrationSource{}, Version: passwordSigninRecordIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return history[len(history)-1:], nil
}

// UserAnonymizationPasswordSigninRecordOriginMigrationSource returns the
// native concurrent index for selected cutover history. Reference applies the
// transactional schema separately before admitting enabled worker dispatch.
func (s StoreSet) UserAnonymizationPasswordSigninRecordOriginMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.passwordSigninRecordHistory != passwordSigninRecordCutover {
		return nil, identity.UnavailableError{}
	}
	return passwordSigninRecordIndexSource{}, nil
}

func (s StoreSet) userAnonymizationPasswordSigninRecordMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	mode := s.state.features.userAnonymization.passwordSigninRecordHistory
	if mode == 0 {
		return catalog, nil
	}
	first := passwordSigninRecordAddVersion
	history, err := (passwordpg.UserAnonymizeSigninRecordMigrationSource{
		Base: passwordpg.MigrationSource{}, AddVersion: first, ValidateVersion: first + 1, CutoverVersion: first + 2,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	const owner ModuleID = "identity/password/postgres"
	owned := migrationHistory{
		namespace: passwordSigninRecordHistoryNamespace, history: history[len(history)-3:],
		owners: map[migrations.Version]ModuleID{first: owner, first + 1: owner},
		guards: []migrationGuard{{version: first, schema: "identity_password",
			columns: []string{"signin_records.erased_cascade_id", "signin_records.erased_generation", "signin_records.erased_contract_version",
				"signin_records.erased_contract_fingerprint", "signin_records.erased_retention_policy_version"},
			constraints: []string{"signin_records.signin_records_user_anonymize_payload"}, functions: []string{"guard_signin_record_disposition"}}},
	}
	if mode == passwordSigninRecordPrepare {
		owned.history = owned.history[:2]
		return append(catalog, owned), nil
	}
	owned.activationBoundary = first + 2
	owned.owners[first+2] = owner
	index, err := (passwordSigninRecordIndexSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, owned, migrationHistory{
		namespace: UserAnonymizationPasswordSigninRecordIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{passwordSigninRecordIndexVersion: owner},
		guards: []migrationGuard{{version: passwordSigninRecordIndexVersion, schema: "identity_password", tables: []string{"signin_records_user_anonymize_origins"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationPasswordSigninRecordStorage(ctx context.Context, mode passwordSigninRecordHistoryMode) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_password.signin_records') AND c.contype='c' AND c.convalidated
  AND c.conname='signin_records_user_anonymize_payload')
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=pg_catalog.to_regclass('identity_password.signin_records') AND a.attname='record'
  AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull=(NOT $1::boolean))
 AND NOT EXISTS (SELECT 1 FROM (VALUES ('signin_record_disposition_guard',31),('signin_record_disposition_no_truncate',34)) p(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('identity_password.signin_records') AND t.tgname=p.name
   AND t.tgtype=p.kind AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0
   AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0
   AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_signin_record_disposition()')))
 AND (NOT $1::boolean OR EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.signin_records_user_anonymize_origins')
  AND i.indrelid=pg_catalog.to_regclass('identity_password.signin_records') AND i.indisvalid AND i.indisready AND i.indislive))`,
		mode == passwordSigninRecordCutover).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
