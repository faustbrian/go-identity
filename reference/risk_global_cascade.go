package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
)

// RiskGlobalCascadeConfiguration selects the identity/risk consumer of the
// global compromise and logout cascades. Contract is the frozen identity/risk
// consumer contract the global owner admitted. RiskSchemas names every
// installed risk schema on this primary, the velocity schema included: an
// installed risk schema left out keeps the acknowledgement pending. Freshness
// bounds how old a velocity checkpoint may be when the acknowledgement commits.
type RiskGlobalCascadeConfiguration struct {
	Contract    kernel.StatusConsumerContract
	RiskSchemas []string
	Freshness   time.Duration
}

// RiskGlobalCascade checkpoints every configured velocity tenant through its
// activated native owner and reconciles them into the one identity/risk
// acknowledgement. It exposes no HTTP endpoint and cannot advance global
// authority. A graph that composes the global-authority advance installs the
// kernel's RiskGlobalConsumerMigrationSource itself, as part of the
// acknowledgement-shape chain its ledger owns; do not install it separately.
// The risk schema's GlobalCompromiseCheckpointMigrationSource must still be
// installed.
type RiskGlobalCascade struct {
	state      *storeState
	reconciler *riskpostgres.GlobalCompromiseReconciler
	contract   kernel.StatusConsumerContract
	tenants    []string
}

func (*RiskGlobalCascade) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.RiskGlobalCascade(redacted)"))
}

// RiskGlobalCascade composes the consumer over this store set's own velocity
// journal and the native verifier its journal recovery was configured with, so
// only observations sealed by the owner that activates these tenants count. A
// durable or velocity-less store set is refused. It performs no IO.
func (s StoreSet) RiskGlobalCascade(c RiskGlobalCascadeConfiguration) (*RiskGlobalCascade, error) {
	if s.state == nil || s.state.durable || len(s.state.tenants) == 0 || s.state.nativeVerifier == (risk.VelocityNativeVerifier{}) {
		return nil, identity.ForbiddenError{}
	}
	verifier := s.state.nativeVerifier
	tenants := make([]string, 0, len(s.state.tenants))
	for tenant := range s.state.tenants {
		tenants = append(tenants, tenant)
	}
	slices.Sort(tenants)
	reconciler, err := riskpostgres.NewGlobalCompromiseReconciler(riskpostgres.GlobalCompromiseReconcilerConfig{
		Journal: s.state.journal, NativeVerifier: verifier, Contract: c.Contract, Tenants: tenants, RiskSchemas: c.RiskSchemas, Freshness: c.Freshness,
	})
	if err != nil {
		return nil, err
	}
	return &RiskGlobalCascade{state: s.state, reconciler: reconciler, contract: c.Contract, tenants: tenants}, nil
}

// Contract returns the frozen identity/risk consumer contract.
func (g *RiskGlobalCascade) Contract() kernel.StatusConsumerContract {
	if g == nil {
		return kernel.StatusConsumerContract{}
	}
	return g.contract
}

// Checkpoint observes every configured tenant's activated velocity pair for
// the original cascade and records each sealed observation. It attempts every
// tenant: one without a current activation, or a failed observation, does not
// stop the others, whose checkpoints are recorded. It then returns the first
// failure, identity.UnavailableError for an inactive tenant, and the
// acknowledgement stays pending until a later Checkpoint covers every tenant.
// It never recovers velocity.
func (g *RiskGlobalCascade) Checkpoint(ctx context.Context, event riskpostgres.GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope) error {
	work, done, err := g.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	var first error
	for _, tenant := range g.tenants {
		if err := g.checkpoint(work, event, scope, tenant); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (g *RiskGlobalCascade) checkpoint(ctx context.Context, event riskpostgres.GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope, tenant string) error {
	g.state.mu.Lock()
	var health *velocityHealth
	if t := g.state.tenants[tenant]; t != nil {
		health = t.health
	}
	g.state.mu.Unlock()
	if health == nil || health.checkpoint == nil {
		return identity.UnavailableError{}
	}
	checkpoint, err := health.checkpoint(ctx, scope.CascadeID)
	if err != nil {
		return err
	}
	return g.reconciler.RecordCheckpoint(ctx, event, scope, checkpoint.Observation())
}

// Acknowledge records the identity/risk consumer of the original cascade once
// every tenant holds a fresh post-request checkpoint of its current healthy
// epoch and every risk schema proves no global binding. Otherwise it returns
// riskpostgres.ErrGlobalCompromisePending. A replay returns the original.
func (g *RiskGlobalCascade) Acknowledge(ctx context.Context, event riskpostgres.GlobalCascadeEvent, scope kernel.RiskGlobalConsumerScope) (kernel.RiskGlobalConsumerAdmission, error) {
	work, done, err := g.enter(ctx)
	if err != nil {
		return kernel.RiskGlobalConsumerAdmission{}, err
	}
	defer done()
	return g.reconciler.Reconcile(work, event, scope)
}

// enter joins the store set's lifetime: Close cancels and drains it.
func (g *RiskGlobalCascade) enter(ctx context.Context) (context.Context, func(), error) {
	if g == nil || g.state == nil || g.reconciler == nil || ctx == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_risk_global_cascade"}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	s := g.state
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, identity.UnavailableError{}
	}
	if s.active == 0 {
		s.drained = make(chan struct{})
	}
	s.active++
	s.mu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, s.config.RecoveryTimeout)
	stop := context.AfterFunc(s.lifetime, cancel)
	return bounded, func() {
		stop()
		cancel()
		s.mu.Lock()
		s.active--
		if s.active == 0 {
			close(s.drained)
		}
		s.mu.Unlock()
	}, nil
}
