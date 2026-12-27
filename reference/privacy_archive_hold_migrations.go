package reference

import (
	"context"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) privacyArchiveHoldMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || !f.archiveHoldHistory && f.userAnonymization == nil {
		return catalog, nil
	}
	// Archive tables are a permanent optional suffix. The existing shared
	// kernel/status history stays byte-identical across selection and upgrade.
	const first = 3500
	base := fixedMigrationSource(catalog[0].history)
	var source migrations.Source = kernel.PrivacyExportMigrationSource{Base: base, Version: first}
	// Settlement, composed with every user anonymization, reads the export
	// object cut, so it needs the whole export history. A graph that once
	// installed only the fence gets the rest as a forward suffix of the same
	// namespace; landed steps are unchanged.
	settlement := f.userAnonymization != nil && f.userAnonymization.settlement != nil
	if !f.archiveHoldHistory && !settlement {
		// Anonymization needs the same durable privacy fence, not export jobs
		// or object workers. Preserve the existing namespace and prefix bytes.
		full, err := source.Load(ctx)
		if err != nil {
			return nil, err
		}
		return append(catalog, migrationHistory{namespace: "identity_privacy_archive", history: full[len(base):],
			owners: map[migrations.Version]ModuleID{first: "identity/postgres"},
			guards: []migrationGuard{{version: first, schema: "identity", columns: []string{"users.privacy_epoch", "users.privacy_disposition"}}}}), nil
	}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 2, ValidationVersion: first + 3}
	source = kernel.PrivacyExportObjectMigrationSource{Base: source, Version: first + 4}
	source = kernel.PrivacyExportObjectSealMigrationSource{Base: source, Version: first + 5, ValidationVersion: first + 6}
	source = kernel.PrivacyExportObjectPublicationMigrationSource{Base: source, Version: first + 7, ValidationVersion: first + 8}
	source = kernel.PrivacyExportObjectCancellationMigrationSource{Base: source, Version: first + 9, ValidationVersion: first + 10}
	if s.state.features.archiveErasureHistory {
		source = kernel.PrivacyExportErasureAttemptMigrationSource{Base: source, Version: first + 11}
	}
	full, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	steps := full[len(base):]
	owners := make(map[migrations.Version]ModuleID, len(steps))
	for _, step := range steps {
		owners[step.Version()] = "identity/postgres"
	}
	guards := []migrationGuard{
		{version: first, schema: "identity", columns: []string{"users.privacy_epoch", "users.privacy_disposition"}},
		{version: first + 1, schema: "identity", tables: []string{"privacy_export_jobs"}},
		{version: first + 2, schema: "identity", columns: []string{"privacy_export_jobs.worker_generation"}},
		{version: first + 4, schema: "identity", tables: []string{"privacy_export_objects"}},
		{version: first + 5, schema: "identity", columns: []string{"privacy_export_objects.manifest_record"}},
		{version: first + 7, schema: "identity", columns: []string{"privacy_export_objects.published_at"}},
		{version: first + 9, schema: "identity", constraints: []string{"privacy_export_objects.identity_privacy_export_object_cancellation_bound"}},
	}
	if s.state.features.archiveErasureHistory {
		guards = append(guards, migrationGuard{version: first + 11, schema: "identity", tables: []string{"privacy_export_erasure_attempts"}})
	}
	return append(catalog, migrationHistory{namespace: "identity_privacy_archive", history: steps, owners: owners, guards: guards}), nil
}
