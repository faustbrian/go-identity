package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordResetCompletionOutputIndexNamespace is the separate
// native migration namespace for the concurrent email-reset origin index.
const UserAnonymizationPasswordResetCompletionOutputIndexNamespace = "identity_pw_reset_anonymization_origin"

const passwordResetCompletionOutputIndexVersion migrations.Version = 52

type passwordResetCompletionOutputIndexSource struct{}

func (passwordResetCompletionOutputIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (passwordpg.UserAnonymizePasswordResetCompletionOriginsMigrationSource{
		Base: passwordpg.MigrationSource{}, Version: passwordResetCompletionOutputIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return history[len(history)-1:], nil
}

// UserAnonymizationPasswordResetCompletionOutputMigrationSource returns the
// selected concurrent origin index. Apply the Reference transactional plan
// first, then run this source in its native migration namespace. Retaining
// history exposes the source even when dispatch is disabled.
func (s StoreSet) UserAnonymizationPasswordResetCompletionOutputMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.passwordResetOutputHistory {
		return nil, identity.UnavailableError{}
	}
	return passwordResetCompletionOutputIndexSource{}, nil
}

func userAnonymizationPasswordResetOutputIndexCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	index, err := (passwordResetCompletionOutputIndexSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasswordResetCompletionOutputIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{passwordResetCompletionOutputIndexVersion: "identity/password/postgres"},
		guards: []migrationGuard{{version: passwordResetCompletionOutputIndexVersion, schema: "identity_password", tables: []string{"replacements_user_anonymize_reset_completion_origins"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationPasswordResetOutputStorage(ctx context.Context, phone bool) error {
	index := "identity_password.replacements_user_anonymize_reset_completion_origins"
	if phone {
		index = "identity_password.replacements_user_anonymize_phone_reset_completion_origins"
	}
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid=pg_catalog.to_regclass('identity.commands') AND c.convalidated
 AND c.conname='identity_password_reset_output_disposition_shape'
 AND (NOT $1::boolean OR position('identity.phone.password-reset-complete' in pg_catalog.pg_get_constraintdef(c.oid))>0))
AND (SELECT count(*)=2 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND t.tgname IN ('identity_password_reset_output_disposition_insert','identity_password_reset_output_disposition_update'))
AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass($2)
 AND i.indrelid=pg_catalog.to_regclass('identity_password.replacements') AND i.indisvalid AND i.indisready AND i.indislive)`, phone, index).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
