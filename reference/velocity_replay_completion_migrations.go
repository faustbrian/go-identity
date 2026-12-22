package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// VelocityReplayCompletionMigrationNamespace is the independent native ledger
// for the replay-completion expansion, installed after the publication
// lifecycle expansion. The shared Reference prefix is unchanged.
const VelocityReplayCompletionMigrationNamespace = "identity_risk_replay_completion"

// VelocityReplayCompletionMigrationSource returns only the native owner's two
// forward steps for this selected or retained profile: 1015, the completion
// table, then 1016, the concurrent unique velocity_epochs(tenant_id, epoch)
// index, which runs outside a transaction. Install after the publication
// lifecycle source with the existing native runner and
// VelocityReplayCompletionMigrationNamespace; see the risk/postgres README for
// the index runbook. Source loading performs no IO or activation.
func (s StoreSet) VelocityReplayCompletionMigrationSource() migrations.Source {
	if s.state == nil {
		return velocityReplayCompletionSource{}
	}
	return velocityReplayCompletionSource{schema: s.state.config.Schema, selected: s.replayCompletionSelected()}
}

func (s StoreSet) replayCompletionSelected() bool {
	return s.state != nil && (s.state.velocityPublication != nil && s.state.velocityPublication.replayCompletion || s.state.config.RetainReplayCompletionHistory)
}

type velocityReplayCompletionSource struct {
	schema   string
	selected bool
}

func (s velocityReplayCompletionSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if !s.selected {
		return nil, identity.InvalidInputError{Field: "reference_velocity_replay_completion_migrations"}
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
	lifecycle := riskpg.VelocityPublicationLifecycleMigrationSource{Base: activation, Version: 1012}
	history, err := (riskpg.VelocityReplayCompletionMigrationSource{Base: lifecycle, Version: 1015}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(history[len(history)-2:]), nil
}

// requireVelocityEpochLineageIndex denies recovery unless the concurrent
// lineage index is present, unique, valid and ready. An interrupted concurrent
// build leaves an invalid index that a ledger entry alone would not reveal.
func requireVelocityEpochLineageIndex(ctx context.Context, state *storeState) error {
	var valid bool
	if err := state.pool.Raw().QueryRow(ctx, `SELECT COALESCE(bool_and(i.indisvalid AND i.indisready AND i.indisunique),false) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname='velocity_epoch_tenant_lineage'`, state.config.Schema).Scan(&valid); err != nil {
		return identity.UnavailableError{}
	}
	if !valid {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
