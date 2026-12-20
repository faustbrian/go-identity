package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	emailpg "github.com/faustbrian/go-identity/email/postgres"
)

// EmailDeletionCheckpointWorker leases this graph's primary and lifetime. It
// has no deletion-request, coordinator-application or account-closure authority.
type EmailDeletionCheckpointWorker struct {
	state  *storeState
	native *emailpg.DeletionCheckpointContributor
}

var _ email.LifecycleCheckpointContributor = (*EmailDeletionCheckpointWorker)(nil)

func (*EmailDeletionCheckpointWorker) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailDeletionCheckpointWorker(redacted)"))
}

// EmailDeletionCheckpoints explicitly selects the closed native pending-deletion
// consumer. Install the root deletion, email retirement and deletion checkpoint
// histories first. Construction grants no authority over a subject or cascade.
func (f FeatureSet) EmailDeletionCheckpoints(c emailpg.DeletionCheckpointConfig) (*EmailDeletionCheckpointWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || !f.state.features.ready {
		return nil, identity.UnavailableError{}
	}
	native, err := emailpg.NewDeletionCheckpointContributor(f.state.pool, c)
	if err != nil {
		return nil, err
	}
	return &EmailDeletionCheckpointWorker{state: f.state, native: native}, nil
}

// ContributeLifecycle authenticates the exact original deletion confirmation in
// the native owner's transaction; an empty directory alone proves nothing.
func (w *EmailDeletionCheckpointWorker) ContributeLifecycle(ctx context.Context, c email.LifecycleCheckpointCommand) (email.LifecycleCheckpointResult, error) {
	if w == nil || w.native == nil || w.state == nil || c.Operation != email.LifecycleCheckpointDelete || c.Validate() != nil {
		return email.LifecycleCheckpointResult{}, email.InvalidLifecycleCheckpointError{}
	}
	if w.state.tenants[string(c.TenantID)] == nil {
		return email.LifecycleCheckpointResult{}, identity.UnavailableError{}
	}
	call, done, err := w.state.enterFeature(ctx, true)
	if err != nil {
		return email.LifecycleCheckpointResult{}, err
	}
	defer done()
	return w.native.ContributeLifecycle(call, c)
}
