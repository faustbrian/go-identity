package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// VelocityUnavailableLifecycleMigrationNamespace is the independent native
// ledger for the epoch withdrawal expansion, installed after the publication
// lifecycle expansion. The shared Reference prefix is unchanged.
const VelocityUnavailableLifecycleMigrationNamespace = "identity_risk_epoch_unavailable"

// VelocityUnavailableLifecycleMigrationSource returns only the native owner's
// two forward steps for this selected or retained profile: 1017, the
// withdrawal head columns with a NOT VALID constraint, then 1018, its
// validation. They follow publication 1012..1014 and replay completion
// 1015..1016 in the same velocity chain and live in their own ledger, so no
// reserved version is reused. Install after the publication lifecycle source
// with the existing native runner in
// VelocityUnavailableLifecycleMigrationNamespace. Loading performs no IO.
func (s StoreSet) VelocityUnavailableLifecycleMigrationSource() migrations.Source {
	if s.state == nil {
		return velocityUnavailableLifecycleSource{}
	}
	return velocityUnavailableLifecycleSource{schema: s.state.config.Schema, selected: s.unavailableLifecycleSelected()}
}

func (s StoreSet) unavailableLifecycleSelected() bool {
	return s.state != nil && (s.state.velocityPublication != nil && s.state.velocityPublication.unavailableLifecycle || s.state.config.RetainUnavailableLifecycleHistory)
}

type velocityUnavailableLifecycleSource struct {
	schema   string
	selected bool
}

func (s velocityUnavailableLifecycleSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if !s.selected {
		return nil, identity.InvalidInputError{Field: "reference_velocity_unavailable_lifecycle_migrations"}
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
	history, err := (riskpg.VelocityUnavailableLifecycleMigrationSource{Base: lifecycle, Version: 1017}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(history[len(history)-2:]), nil
}

// identityOutboxCanonicalIndexSQL mirrors the canonical outbox's own
// structural proof of its retained event-ID index. Withdrawals stage through
// that binding, so recovery waits for it rather than failing mid-acquisition.
const identityOutboxCanonicalIndexSQL = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_index x
 JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=i.relnamespace
 JOIN pg_catalog.pg_class t ON t.oid=x.indrelid
 JOIN pg_catalog.pg_namespace tn ON tn.oid=t.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid AND a.attname='canonical_event_id'
 WHERE n.nspname='public' AND i.relname='identity_outbox_canonical_event_id'
 AND tn.nspname='public' AND t.relname='identity_outbox_bindings'
 AND x.indisunique AND x.indisvalid AND x.indisready
 AND x.indnatts=1 AND x.indnkeyatts=1 AND x.indkey[0]=a.attnum
 AND x.indexprs IS NULL
 AND pg_catalog.pg_get_expr(x.indpred,x.indrelid)='(canonical_event_id IS NOT NULL)')`

func requireIdentityOutboxCanonicalIndex(ctx context.Context, state *storeState) error {
	var valid bool
	if err := state.pool.Raw().QueryRow(ctx, identityOutboxCanonicalIndexSQL).Scan(&valid); err != nil || !valid {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

// requireVelocityUnavailableLifecycleValidated denies recovery until step 1018
// has validated the withdrawal-head constraint that step 1017 added NOT VALID;
// a ledger entry alone does not prove the validation committed.
func requireVelocityUnavailableLifecycleValidated(ctx context.Context, state *storeState) error {
	var validated bool
	if err := state.pool.Raw().QueryRow(ctx, `SELECT COALESCE(bool_and(k.convalidated),false) FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname='velocity_epochs' AND k.conname='velocity_epoch_unavailable_lifecycle_valid' AND k.contype='c'`, state.config.Schema).Scan(&validated); err != nil || !validated {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
