package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// VelocityPublicationLifecycleMigrationNamespace is the independent native
// ledger for the epoch publication expansion. The shared Reference prefix and
// its permanent Kernel allocations are unchanged.
const VelocityPublicationLifecycleMigrationNamespace = "identity_risk_epoch_publication"

// VelocityPublicationLifecycleMigrationSource returns only the native owner's
// three forward expansion steps for this selected or explicitly retained
// profile. Install after the legacy Reference source, with the existing native
// runner and VelocityPublicationLifecycleMigrationNamespace. Each step retains
// its own transaction; Reference command Apply must not merge these steps.
// Canonical outbox installation independently uses its upstream source and
// existing identity_outbox ledger. Source loading performs no IO or activation.
func (s StoreSet) VelocityPublicationLifecycleMigrationSource() migrations.Source {
	if s.state == nil {
		return velocityPublicationExpansionSource{}
	}
	return velocityPublicationExpansionSource{schema: s.state.config.Schema, selected: s.state.velocityPublication != nil || s.state.config.RetainPublicationLifecycleHistory}
}

type velocityPublicationExpansionSource struct {
	schema   string
	selected bool
}

func (s velocityPublicationExpansionSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if !s.selected {
		return nil, identity.InvalidInputError{Field: "reference_velocity_publication_migrations"}
	}
	base := riskpg.MigrationSource{Schema: s.schema, Version: 1000}
	issued := riskpg.IssuanceIDMigrationSource{Base: base, Version: 1001}
	reserved := riskpg.ReservationMigrationSource{Base: issued, Version: 1002}
	counter := riskpg.CounterMigrationSource{Base: reserved, Version: 1003}
	journal := riskpg.VelocityMigrationSource{Base: counter, Version: 1004}
	intent := riskpg.VelocityIntentMigrationSource{Base: journal, Version: 1005}
	integrity := riskpg.VelocityIntegrityMigrationSource{Base: intent, Version: 1006}
	replay := riskpg.VelocityReplayMigrationSource{Base: integrity, Version: 1007}
	applied := riskpg.VelocityAppliedMigrationSource{Base: replay, Version: 1008}
	coverage := riskpg.VelocityCoverageMigrationSource{Base: applied, Version: 1009}
	publication := riskpg.VelocityPublicationMigrationSource{Base: coverage, Version: 1010}
	activation := riskpg.VelocityActivationMigrationSource{Base: publication, Version: 1011}
	history, err := (riskpg.VelocityPublicationLifecycleMigrationSource{Base: activation, Version: 1012}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(history[len(history)-3:]), nil
}

func (s StoreSet) velocityPublicationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.velocityPublication == nil && !s.state.config.RetainPublicationLifecycleHistory {
		return catalog, nil
	}
	steps, err := s.VelocityPublicationLifecycleMigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	result := slices.Clone(catalog)
	result = append(result, migrationHistory{
		namespace: VelocityPublicationLifecycleMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1012: "identity/risk/postgres", 1013: "identity/risk/postgres", 1014: "identity/risk/postgres"},
		guards: []migrationGuard{
			{version: 1012, schema: s.state.config.Schema, columns: []string{"velocity_epochs.lifecycle_revision", "velocity_epochs.publication_lifecycle_event_id"}},
			{version: 1013, schema: s.state.config.Schema, constraints: []string{"velocity_epochs.velocity_epoch_lifecycle_revision_valid"}},
		},
		nativeOnly: true, nativeAfterReference: true,
	})
	if s.replayCompletionSelected() {
		completion, err := s.VelocityReplayCompletionMigrationSource().Load(ctx)
		if err != nil {
			return nil, err
		}
		result = append(result, migrationHistory{
			namespace: VelocityReplayCompletionMigrationNamespace, history: completion,
			owners: map[migrations.Version]ModuleID{1015: "identity/risk/postgres", 1016: "identity/risk/postgres"},
			guards: []migrationGuard{
				{version: 1015, schema: s.state.config.Schema, tables: []string{"velocity_replay_completions"}},
				{version: 1016, schema: s.state.config.Schema, tables: []string{"velocity_epoch_tenant_lineage"}},
			},
			nativeOnly: true, nativeAfterReference: true,
		})
	}
	if s.unavailableLifecycleSelected() {
		withdrawal, err := s.VelocityUnavailableLifecycleMigrationSource().Load(ctx)
		if err != nil {
			return nil, err
		}
		result = append(result, migrationHistory{
			namespace: VelocityUnavailableLifecycleMigrationNamespace, history: withdrawal,
			owners: map[migrations.Version]ModuleID{1017: "identity/risk/postgres", 1018: "identity/risk/postgres"},
			guards: []migrationGuard{
				{version: 1017, schema: s.state.config.Schema, columns: []string{"velocity_epochs.unavailable_lifecycle_revision", "velocity_epochs.unavailable_lifecycle_event_id"}},
				{version: 1017, schema: s.state.config.Schema, constraints: []string{"velocity_epochs.velocity_epoch_unavailable_lifecycle_valid"}},
			},
			nativeOnly: true, nativeAfterReference: true,
		})
	}
	// Bare velocity graphs have no feature infrastructure histories. Reuse the
	// same existing owner catalog; never install a second audit/outbox authority.
	counts := map[string]int{"audit": 0, "outbox": 0, "identity_outbox": 0}
	for _, h := range result {
		if _, infrastructure := counts[h.namespace]; infrastructure {
			counts[h.namespace]++
		}
	}
	if counts["audit"] == 0 && counts["outbox"] == 0 && counts["identity_outbox"] == 0 {
		result, err = infrastructureMigrationCatalog(ctx, result)
		if err != nil {
			return nil, err
		}
	} else if counts["audit"] != 1 || counts["outbox"] != 1 || counts["identity_outbox"] != 1 {
		return nil, identity.InvalidInputError{Field: "reference_velocity_publication_migrations"}
	}
	return canonicalLifecycleOutboxMigrationCatalog(ctx, result, "reference_velocity_publication_migrations")
}

func (s StoreSet) requireVelocityPublicationMigrations(ctx context.Context) error {
	modules := []ModuleID{"identity/postgres", "identity/risk/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity"}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	var selected []migrationHistory
	for _, h := range catalog {
		if h.namespace == VelocityPublicationLifecycleMigrationNamespace || h.namespace == VelocityReplayCompletionMigrationNamespace || h.namespace == VelocityUnavailableLifecycleMigrationNamespace || h.namespace == "audit" || h.namespace == "outbox" || h.namespace == "identity_outbox" {
			selected = append(selected, h)
		}
	}
	want := 4
	if s.replayCompletionSelected() {
		want++
	}
	if s.unavailableLifecycleSelected() {
		want++
	}
	if len(selected) != want {
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	if s.state.velocityPublication != nil && s.state.velocityPublication.replayCompletion {
		if err := requireVelocityEpochLineageIndex(ctx, s.state); err != nil {
			return err
		}
	}
	if s.state.velocityPublication != nil && s.state.velocityPublication.unavailableLifecycle {
		if err := requireIdentityOutboxCanonicalIndex(ctx, s.state); err != nil {
			return err
		}
		if err := requireVelocityUnavailableLifecycleValidated(ctx, s.state); err != nil {
			return err
		}
	}
	return ctx.Err()
}
