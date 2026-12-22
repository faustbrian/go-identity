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

// velocityEpochLineageIndexSQL proves the exact lineage index: unique, valid
// and ready, on the schema's velocity_epochs, keyed by exactly
// (tenant_id, epoch), with no expressions, INCLUDE columns or predicate. A
// same-named index of another shape, or one left invalid by an interrupted
// concurrent build, is not proof.
const velocityEpochLineageIndexSQL = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_index x
 JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=i.relnamespace
 JOIN pg_catalog.pg_class t ON t.oid=x.indrelid
 JOIN pg_catalog.pg_namespace tn ON tn.oid=t.relnamespace
 JOIN pg_catalog.pg_attribute ta ON ta.attrelid=t.oid AND ta.attname='tenant_id' AND NOT ta.attisdropped
 JOIN pg_catalog.pg_attribute ea ON ea.attrelid=t.oid AND ea.attname='epoch' AND NOT ea.attisdropped
 WHERE n.nspname=$1 AND i.relname='velocity_epoch_tenant_lineage'
 AND tn.nspname=$1 AND t.relname='velocity_epochs'
 AND x.indisunique AND x.indisvalid AND x.indisready
 AND x.indnatts=2 AND x.indnkeyatts=2 AND x.indkey[0]=ta.attnum AND x.indkey[1]=ea.attnum
 AND x.indexprs IS NULL AND x.indpred IS NULL)`

// requireVelocityEpochLineageIndex denies recovery unless the exact lineage
// index is proven. A ledger entry alone would not reveal an interrupted build.
func requireVelocityEpochLineageIndex(ctx context.Context, state *storeState) error {
	var valid bool
	if err := state.pool.Raw().QueryRow(ctx, velocityEpochLineageIndexSQL, state.config.Schema).Scan(&valid); err != nil {
		return identity.UnavailableError{}
	}
	if !valid {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
