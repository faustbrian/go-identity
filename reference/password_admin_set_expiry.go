package reference

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ExpireAbandonedAdminPasswordSetKeys resolves one bounded page (limit 1..64)
// of keyed administrative password set requests whose command never started.
// A key past its sealed preparation deadline gets the permanent expiry fence;
// with user anonymization composed, its sealed input is erased in the same
// write. It owns no background work: the deployment schedules it, keeping the
// returned cursor and restarting from the zero cursor once More is false.
func (w WorkerSet) ExpireAbandonedAdminPasswordSetKeys(ctx context.Context, after kernel.ExpirableRequestKey, limit int) (passwordpg.AdminPasswordSetKeyExpiryResult, kernel.ExpirableRequestKeyPage, error) {
	s := w.state
	if s == nil {
		return passwordpg.AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return passwordpg.AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, err
	}
	defer done()
	p := s.features.adminPasswordSet
	if p == nil || p.keyed == nil {
		return passwordpg.AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, identity.UnavailableError{}
	}
	return p.keyed.ExpireAbandonedAdminPasswordSetKeys(bounded, after, limit)
}

// adminPasswordSetExpiryMigrationCatalog makes the keyed admin password set
// expiry worker's storage part of the plan whenever the keyed owner is
// composed: the shared request preparation disposition prefix, whose erasure
// column the worker's selection reads, and request-key expiry, which its
// fence writes. A history a selected feature already installs is kept as is;
// user anonymization later appends its own steps to the same disposition
// namespace after this prefix.
func (s StoreSet) adminPasswordSetExpiryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	p := s.state.features.adminPasswordSet
	if p == nil || p.keyed == nil {
		return catalog, nil
	}
	disposition, expiry := false, false
	for _, h := range catalog {
		disposition = disposition || h.namespace == requestPreparationDispositionNamespace
		for _, step := range h.history {
			expiry = expiry || step.Name() == "identity_request_key_expiry"
		}
	}
	if !disposition {
		const first migrations.Version = 5200
		base := kernel.RequestKeyPreparationMigrationSource{
			Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
		}
		full, err := (kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: first, ValidationVersion: first + 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: requestPreparationDispositionNamespace, history: full[len(full)-2:],
			owners: map[migrations.Version]ModuleID{first: "identity/postgres", first + 1: "identity/postgres"},
			guards: []migrationGuard{{version: first, schema: "identity", columns: []string{"request_key_mappings.request_preparation_erased_by"},
				constraints: []string{"request_key_mappings.identity_request_preparation_disposition_shape"}}},
		})
	}
	if !expiry {
		history, err := s.organizationRequestKeyExpiryHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	return catalog, nil
}

// requestPreparationDispositionNamespace holds the shared request
// preparation disposition prefix and its user anonymization successors.
const requestPreparationDispositionNamespace = "identity_request_preparation_disposition"
