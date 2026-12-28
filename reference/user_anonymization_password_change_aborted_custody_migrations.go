package reference

import (
	"cmp"
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordChangeAbortedCustodyMigrationNamespace is the
// forward-only ledger for guarded erasure of aborted Password custody.
const UserAnonymizationPasswordChangeAbortedCustodyMigrationNamespace = "identity_password_change_aborted_custody"

const passwordChangeAbortedCustodyVersion migrations.Version = 5320

// UserAnonymizationPasswordChangeAbortedCustodyMigrationSource returns the
// selected expansion and validation. Apply the Reference transactional plan
// and the native unclaimed-input history first. Neither new step erases data.
func (s StoreSet) UserAnonymizationPasswordChangeAbortedCustodyMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_password_change_aborted_custody_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.passwordChangeAbortedCustodyHistory {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == UserAnonymizationPasswordChangeAbortedCustodyMigrationNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func appendPasswordChangeAbortedCustodyHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	var predecessors []migrations.Migration
	for _, h := range catalog {
		for _, step := range h.history {
			// These exact kernel predecessors are installed in independent
			// namespaces. Do not mix unrelated, potentially overlapping versions.
			switch step.Name() {
			case "identity_command_preparation_counters",
				"identity_user_anonymize_cascade",
				"identity_scim_standalone_preparation_disposition",
				"identity_scim_standalone_preparation_validate",
				"identity_password_change_input_disposition",
				"identity_password_change_output_disposition",
				"identity_password_change_output_disposition_composing",
				"identity_password_change_output_disposition_validate",
				"identity_password_change_unclaimed_input_retirement",
				"identity_password_change_unclaimed_input_retirement_validate":
				predecessors = append(predecessors, step)
			}
		}
	}
	slices.SortFunc(predecessors, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	full, err := (kernel.UserAnonymizePasswordChangeAbortedCustodyMigrationSource{
		Base: fixedMigrationSource(predecessors), Version: passwordChangeAbortedCustodyVersion,
		ValidationVersion: passwordChangeAbortedCustodyVersion + 1,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasswordChangeAbortedCustodyMigrationNamespace,
		history:   full[len(predecessors):],
		owners: map[migrations.Version]ModuleID{
			passwordChangeAbortedCustodyVersion:     "identity/postgres",
			passwordChangeAbortedCustodyVersion + 1: "identity/postgres",
		},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: passwordChangeAbortedCustodyVersion, schema: "identity",
			functions: []string{"require_password_change_aborted_custody_erased"}}},
	}), nil
}
