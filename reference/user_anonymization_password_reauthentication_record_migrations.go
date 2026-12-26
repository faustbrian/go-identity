package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type passwordReauthenticationRecordHistoryMode uint8

const (
	passwordReauthenticationRecordPrepare passwordReauthenticationRecordHistoryMode = iota + 1
	passwordReauthenticationRecordCutover
)

const (
	passwordReauthenticationRecordHistoryNamespace = "identity_pw_reauth_anonymization" // #nosec G101 -- a migration or index namespace name, not a credential.
	passwordReauthenticationRecordAddVersion       = migrations.Version(85)
	passwordReauthenticationRecordIndexVersion     = migrations.Version(88)
)

// UserAnonymizationPasswordReauthenticationRecordIndexNamespace owns the
// concurrent native index, installed through the native migration runner.
const UserAnonymizationPasswordReauthenticationRecordIndexNamespace = "identity_pw_reauth_anonymization_origin" // #nosec G101 -- a migration or index namespace name, not a credential.

func (c UserAnonymizationConfiguration) passwordReauthenticationRecordHistoryMode() passwordReauthenticationRecordHistoryMode {
	if c.passwordReauthenticationRecordSweepSelected() || c.RetainPasswordReauthenticationRecordSweepHistory {
		return passwordReauthenticationRecordCutover
	}
	if c.PreparePasswordReauthenticationRecordSweepHistory {
		return passwordReauthenticationRecordPrepare
	}
	return 0
}

func passwordReauthenticationRecordMigrationSource() passwordpg.UserAnonymizeReauthenticationRecordMigrationSource {
	first := passwordReauthenticationRecordAddVersion
	return passwordpg.UserAnonymizeReauthenticationRecordMigrationSource{
		Base: passwordpg.MigrationSource{}, AddVersion: first, ValidateVersion: first + 1, CutoverVersion: first + 2,
	}
}

type passwordReauthenticationRecordOriginIndexSource struct{}

func (passwordReauthenticationRecordOriginIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (passwordpg.UserAnonymizeReauthenticationRecordOriginsMigrationSource{
		Base: passwordReauthenticationRecordMigrationSource(), Version: passwordReauthenticationRecordIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return history[len(history)-1:], nil
}

// UserAnonymizationPasswordReauthenticationRecordOriginMigrationSource
// returns the post-cutover native-only concurrent index for selected history.
func (s StoreSet) UserAnonymizationPasswordReauthenticationRecordOriginMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.passwordReauthenticationRecordHistory != passwordReauthenticationRecordCutover {
		return nil, identity.UnavailableError{}
	}
	return passwordReauthenticationRecordOriginIndexSource{}, nil
}

func (s StoreSet) userAnonymizationPasswordReauthenticationRecordMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	mode := s.state.features.userAnonymization.passwordReauthenticationRecordHistory
	if mode == 0 {
		return catalog, nil
	}
	first := passwordReauthenticationRecordAddVersion
	history, err := passwordReauthenticationRecordMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	const owner ModuleID = "identity/password/postgres"
	owned := migrationHistory{
		namespace: passwordReauthenticationRecordHistoryNamespace, history: history[len(history)-3:],
		owners: map[migrations.Version]ModuleID{first: owner, first + 1: owner},
		guards: []migrationGuard{{version: first, schema: "identity_password",
			columns: []string{"reauthentication_records.erased_cascade_id", "reauthentication_records.erased_generation", "reauthentication_records.erased_contract_version",
				"reauthentication_records.erased_contract_fingerprint", "reauthentication_records.erased_retention_policy_version"},
			constraints: []string{"reauthentication_records.reauthentication_records_user_anonymize_payload"}, functions: []string{"guard_reauthentication_record_disposition"}}},
	}
	if mode == passwordReauthenticationRecordPrepare {
		owned.history = owned.history[:2]
		return append(catalog, owned), nil
	}
	owned.activationBoundary = first + 2
	owned.owners[first+2] = owner
	index, err := (passwordReauthenticationRecordOriginIndexSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, owned, migrationHistory{
		namespace: UserAnonymizationPasswordReauthenticationRecordIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{passwordReauthenticationRecordIndexVersion: owner},
		guards: []migrationGuard{{version: passwordReauthenticationRecordIndexVersion, schema: "identity_password", tables: []string{"reauthentication_records_user_anonymize_origins"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationPasswordReauthenticationRecordStorage(ctx context.Context, mode passwordReauthenticationRecordHistoryMode) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_password.reauthentication_records') AND c.contype='c' AND c.convalidated
  AND c.conname='reauthentication_records_user_anonymize_payload')
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=pg_catalog.to_regclass('identity_password.reauthentication_records') AND a.attname='record'
  AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull=(NOT $1::boolean))
 AND NOT EXISTS (SELECT 1 FROM (VALUES ('reauthentication_record_disposition_guard',31),('reauthentication_record_disposition_no_truncate',34)) p(name,kind)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('identity_password.reauthentication_records') AND t.tgname=p.name
   AND t.tgtype=p.kind AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0
   AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0
   AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_reauthentication_record_disposition()')))
 AND (NOT $1::boolean OR EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('identity_password.reauthentication_records_user_anonymize_origins')
  AND i.indrelid=pg_catalog.to_regclass('identity_password.reauthentication_records') AND i.indisvalid AND i.indisready AND i.indislive))`,
		mode == passwordReauthenticationRecordCutover).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
