package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPhoneResetCompletionOutputIndexNamespace is the separate
// native migration namespace for the concurrent phone-only origin index.
const UserAnonymizationPhoneResetCompletionOutputIndexNamespace = "identity_pw_phone_reset_anonymization_origin"

const phoneResetCompletionOutputIndexVersion migrations.Version = 53

type phoneResetCompletionOutputIndexSource struct{}

func (phoneResetCompletionOutputIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (passwordpg.UserAnonymizePhoneResetCompletionOriginsMigrationSource{
		Base:    passwordpg.PhonePasswordResetMigrationSource{Base: passwordpg.MigrationSource{}, Version: 27},
		Version: phoneResetCompletionOutputIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// The native material prefix lives in the transactional Reference plan.
	return history[len(history)-1:], nil
}

// UserAnonymizationPhoneResetCompletionOutputMigrationSource returns the
// selected concurrent origin index, even when only history is retained. Apply
// the Reference transactional plan first, then run this native source.
func (s StoreSet) UserAnonymizationPhoneResetCompletionOutputMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.phoneResetOutputHistory {
		return nil, identity.UnavailableError{}
	}
	return phoneResetCompletionOutputIndexSource{}, nil
}

func userAnonymizationPhoneResetOutputIndexCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	index, err := (phoneResetCompletionOutputIndexSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPhoneResetCompletionOutputIndexNamespace, history: index, nativeOnly: true, nativeAfterReference: true,
		owners: map[migrations.Version]ModuleID{phoneResetCompletionOutputIndexVersion: "identity/password/postgres"},
		guards: []migrationGuard{{version: phoneResetCompletionOutputIndexVersion, schema: "identity_password", tables: []string{"replacements_user_anonymize_phone_reset_completion_origins"}}},
	}), nil
}
