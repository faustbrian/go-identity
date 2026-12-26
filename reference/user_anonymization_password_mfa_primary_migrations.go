package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type passwordMFAPrimaryHistoryMode uint8

const (
	passwordMFAPrimaryPrepare passwordMFAPrimaryHistoryMode = iota + 1
	passwordMFAPrimaryCutover
	passwordMFAPrimaryHistoryNamespace = "identity_pw_mfa_primary_anonymization" // #nosec G101 -- a migration or index namespace name, not a credential.
	passwordMFAPrimaryAddVersion       = migrations.Version(80)
	passwordMFAPrimaryIndexVersion     = migrations.Version(83)
)

// UserAnonymizationPasswordMFAPrimaryIndexNamespace owns the standalone
// concurrent retained-primary index. Use the native runner after cutover.
const UserAnonymizationPasswordMFAPrimaryIndexNamespace = "identity_pw_mfa_primary_anonymization_origin" // #nosec G101 -- a migration or index namespace name, not a credential.

func (c UserAnonymizationConfiguration) passwordMFAPrimaryHistoryMode() passwordMFAPrimaryHistoryMode {
	switch {
	case c.passwordMFAPrimarySweepSelected() || c.RetainPasswordMFAPrimarySweepHistory:
		return passwordMFAPrimaryCutover
	case c.PreparePasswordMFAPrimarySweepHistory:
		return passwordMFAPrimaryPrepare
	default:
		return 0
	}
}

func passwordMFAPrimaryMigrationSource() passwordpg.UserAnonymizeMFAPrimaryRecordMigrationSource {
	first := passwordMFAPrimaryAddVersion
	return passwordpg.UserAnonymizeMFAPrimaryRecordMigrationSource{Base: passwordpg.MigrationSource{},
		AddVersion: first, ValidateVersion: first + 1, CutoverVersion: first + 2}
}

type passwordMFAPrimaryIndexSource struct{}

func (passwordMFAPrimaryIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (passwordpg.UserAnonymizeMFAPrimaryOriginsMigrationSource{
		Base: passwordMFAPrimaryMigrationSource(), Version: passwordMFAPrimaryIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Reference owns the transactional phases and records the standalone
	// concurrent index in its native-only namespace.
	return history[len(history)-1:], nil
}

// UserAnonymizationPasswordMFAPrimaryOriginMigrationSource exposes only the
// native concurrent index after choosing retained or enabled cutover history.
// Applying that index grants no authorization and does not start a worker.
func (s StoreSet) UserAnonymizationPasswordMFAPrimaryOriginMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.passwordMFAPrimaryHistory != passwordMFAPrimaryCutover {
		return nil, identity.UnavailableError{}
	}
	return passwordMFAPrimaryIndexSource{}, nil
}

func (s StoreSet) userAnonymizationPasswordMFAPrimaryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	mode := s.state.features.userAnonymization.passwordMFAPrimaryHistory
	if mode == 0 {
		return catalog, nil
	}
	history, err := passwordMFAPrimaryMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	first := passwordMFAPrimaryAddVersion
	const owner ModuleID = "identity/password/postgres"
	phases := migrationHistory{
		namespace: passwordMFAPrimaryHistoryNamespace, history: history[len(history)-3:],
		owners: map[migrations.Version]ModuleID{first: owner, first + 1: owner},
		guards: []migrationGuard{{version: first, schema: "identity_password",
			columns: []string{"mfa_primary_records.erased_cascade_id", "mfa_primary_records.erased_generation", "mfa_primary_records.erased_contract_version",
				"mfa_primary_records.erased_contract_fingerprint", "mfa_primary_records.erased_retention_policy_version"},
			constraints: []string{"mfa_primary_records.mfa_primary_records_user_anonymize_payload"},
			functions:   []string{"guard_mfa_primary_record_disposition"}}},
	}
	if mode == passwordMFAPrimaryPrepare {
		phases.history = phases.history[:2]
		return append(catalog, phases), nil
	}
	phases.activationBoundary = first + 2
	phases.owners[first+2] = owner
	index, err := (passwordMFAPrimaryIndexSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, phases, migrationHistory{
		namespace: UserAnonymizationPasswordMFAPrimaryIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{passwordMFAPrimaryIndexVersion: owner},
		guards: []migrationGuard{{version: passwordMFAPrimaryIndexVersion, schema: "identity_password", tables: []string{"mfa_primary_records_user_anonymize_origins"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationPasswordMFAPrimaryStorage(ctx context.Context, mode passwordMFAPrimaryHistoryMode) error {
	var ready bool
	err := s.state.pool.Raw().QueryRow(ctx, userAnonymizationMFAPrimaryStorageReadySQL, mode == passwordMFAPrimaryCutover).Scan(&ready)
	if err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// The index additionally has an exact definition guard on each native page;
// this startup check prevents a selected graph from serving before rollout.
const userAnonymizationMFAPrimaryStorageReadySQL = `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_password.mfa_primary_records') AND c.contype='c' AND c.convalidated
  AND c.conname='mfa_primary_records_user_anonymize_payload')
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=pg_catalog.to_regclass('identity_password.mfa_primary_records') AND a.attname='record'
  AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull=(NOT $1::boolean))
 AND NOT EXISTS (SELECT 1 FROM (VALUES ('mfa_primary_record_disposition_guard',31),('mfa_primary_record_disposition_no_truncate',34)) p(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('identity_password.mfa_primary_records') AND t.tgname=p.name
   AND t.tgtype=p.kind AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0
   AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0
   AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_mfa_primary_record_disposition()')))
 AND (NOT $1::boolean OR EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.mfa_primary_records_user_anonymize_origins')
  AND i.indrelid=pg_catalog.to_regclass('identity_password.mfa_primary_records') AND i.indisvalid AND i.indisready AND i.indislive
  AND pg_catalog.pg_get_indexdef(i.indexrelid)='CREATE INDEX mfa_primary_records_user_anonymize_origins ON identity_password.mfa_primary_records USING btree (tenant_id, user_id, command_id) WHERE (record IS NOT NULL)'))`
