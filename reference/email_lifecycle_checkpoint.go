package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	emailpg "github.com/faustbrian/go-identity/email/postgres"
)

// EmailLifecycleCheckpointWorker binds explicit email-owner checkpoint policy
// to this graph's same primary and lifetime. It owns no background work and
// cannot finalize an identity cascade or select another lifecycle operation.
type EmailLifecycleCheckpointWorker struct {
	service UserAnonymizationService
	native  *emailpg.LifecycleCheckpointContributor
}

var _ email.LifecycleCheckpointContributor = (*EmailLifecycleCheckpointWorker)(nil)

func (*EmailLifecycleCheckpointWorker) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailLifecycleCheckpointWorker(redacted)"))
}

// EmailLifecycleCheckpoints selects the native email anonymization consumer
// only on a live graph with the existing identity anonymization owner. Install
// its native retirement/checkpoint schemas first. The exact frozen admission
// must match c's policy/contract; configuration itself grants no erase authority.
func (f FeatureSet) EmailLifecycleCheckpoints(c emailpg.LifecycleCheckpointConfig) (*EmailLifecycleCheckpointWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.userAnonymization == nil {
		return nil, identity.UnavailableError{}
	}
	native, err := emailpg.NewLifecycleCheckpointContributor(f.state.pool, c)
	if err != nil {
		return nil, err
	}
	return &EmailLifecycleCheckpointWorker{service: UserAnonymizationService{state: f.state}, native: native}, nil
}

// ContributeLifecycle conserves original native admission and same-transaction
// checkpoint ownership. Closing or disabling the graph denies new invocations.
func (w *EmailLifecycleCheckpointWorker) ContributeLifecycle(ctx context.Context, c email.LifecycleCheckpointCommand) (email.LifecycleCheckpointResult, error) {
	if w == nil || w.native == nil || c.Validate() != nil {
		return email.LifecycleCheckpointResult{}, email.InvalidLifecycleCheckpointError{}
	}
	call, done, _, err := w.service.enter(ctx, c.TenantID)
	if err != nil {
		return email.LifecycleCheckpointResult{}, err
	}
	defer done()
	return w.native.ContributeLifecycle(call, c)
}
