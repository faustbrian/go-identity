package reference

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"

	identity "github.com/faustbrian/go-identity"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// VelocityRetentionWorker prunes the composed velocity counters: the Valkey
// velocity journal (resolved and abandoned attempts past
// riskpg.VelocityPruneAge) or the durable counter store (expired windows and
// attempts past riskpg.DurableCounterPruneAge). Both carry keyed digests of
// user identifiers and would otherwise grow without bound. It borrows the
// initialized graph and owns no background work; run it on a bounded schedule
// per tenant. The identity/risk anonymization consumer runs the same prune
// inside its wait.
//
// Reference runs no background loop for it. The operator must call Prune for
// every velocity tenant on a schedule shorter than the maximum velocity
// window. Recovery after a native store expiry fails closed while a tenant
// holds an unresolved attempt the native receipt no longer proves, and only
// this prune retires that attempt once it is older than
// riskpg.VelocityPruneAge (about two hours plus the stamp lead): without the
// schedule such a tenant stays blocked. Retiring an unresolved attempt writes
// a velocity_retirements audit row, so the prune history must include its
// retirement audit step.
type VelocityRetentionWorker struct{ features FeatureSet }

// VelocityRetention returns the retention worker of the graph's velocity
// counters.
func (f FeatureSet) VelocityRetention() (*VelocityRetentionWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	return &VelocityRetentionWorker{features: f}, nil
}

// Prune runs one bounded batch (limit 1..1024) for one configured velocity
// tenant. Repeat while Remaining.
func (w *VelocityRetentionWorker) Prune(ctx context.Context, tenant identity.TenantID, limit int) (VelocityRetentionResult, error) {
	if w == nil || w.features.state == nil {
		return VelocityRetentionResult{}, identity.UnavailableError{}
	}
	s := w.features.state
	s.mu.Lock()
	closed, configured, durable, journal, store := s.closed, s.tenants[string(tenant)] != nil, s.durable, s.journal, s.durableStore
	s.mu.Unlock()
	if closed || !configured {
		return VelocityRetentionResult{}, identity.UnavailableError{}
	}
	if durable {
		r, err := store.Prune(ctx, string(tenant), limit)
		return VelocityRetentionResult{Pruned: r.Pruned, Remaining: r.Remaining}, err
	}
	r, err := journal.Prune(ctx, string(tenant), limit)
	return VelocityRetentionResult{Pruned: r.Pruned, Remaining: r.Remaining}, err
}

// VelocityRetentionResult reports one retention batch.
type VelocityRetentionResult struct {
	Pruned    int
	Remaining bool
}

// VelocityPruneMigrationNamespace owns the sealed pruned_through watermark of
// the velocity journal. It is not part of the Reference plan, so existing
// velocity histories stay exactly as installed: apply
// VelocityPruneMigrationSource with the native runner. Until it exists the
// velocity prune, and so the identity/risk anonymization wait, is
// unavailable, and readiness reports velocity_prune_watermark_missing. The
// same history's second step adds the retirement audit; apply it immediately
// before switching traffic to the new code. Until it exists, a prune batch
// holding an aged unresolved attempt fails, which also stalls the
// identity/risk anonymization wait, so readiness denies with
// schema_incompatible.
const VelocityPruneMigrationNamespace = "identity_risk_velocity_prune"

// velocityPruneMigrationVersion sits above the risk module's selectable
// prefix versions.
const velocityPruneMigrationVersion = 2100

// VelocityPruneMigrationSource returns the velocity prune watermark history of
// a graph that journals Valkey velocity.
func (s StoreSet) VelocityPruneMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || s.state.durable {
		return nil, identity.UnavailableError{}
	}
	return riskpg.VelocityPruneMigrationSource{Schema: s.state.config.Schema, Version: velocityPruneMigrationVersion}, nil
}

// DurableCounterPruneMigrationNamespace owns the durable counter retention
// column and legacy_through, a transactional Reference history selected with
// durable admission.
const DurableCounterPruneMigrationNamespace = "identity_durable_admission_prune"

// DurableCounterPruneIndexMigrationNamespace owns the two durable prune
// indexes. Apply DurableCounterPruneIndexMigrationSource with the native
// runner, outside any transaction, after the Reference plan: the prune is
// correct without them but scans each tenant's rows until they exist.
const DurableCounterPruneIndexMigrationNamespace = "identity_durable_admission_prune_indexes"

func durableCounterPruneSource(schema string) riskpg.DurableCounterPruneMigrationSource {
	return riskpg.DurableCounterPruneMigrationSource{Schema: schema, ColumnVersion: 2101, DefaultVersion: 2102, AttemptIndex: 2103, WindowIndex: 2104}
}

// DurableCounterPruneIndexMigrationSource returns the concurrent durable prune
// index steps of a durable-admission graph.
func (s StoreSet) DurableCounterPruneIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || !s.state.durable {
		return nil, identity.UnavailableError{}
	}
	return durableCounterPruneIndexSource{schema: s.state.config.Schema}, nil
}

// durableCounterPruneIndexSource loads only the concurrent index steps of the
// durable counter prune history, under the runner's own context.
type durableCounterPruneIndexSource struct{ schema string }

func (s durableCounterPruneIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := durableCounterPruneSource(s.schema).Load(ctx)
	if err != nil {
		return nil, err
	}
	return steps[2:], nil
}
