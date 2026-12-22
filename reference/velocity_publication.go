package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// VelocityPublicationLifecycleConfiguration selects the existing primary
// publication's canonical lifecycle and security audit. These canonical opaque
// IDs identify a deployment-authenticated service worker and its policy, never
// request input. The native owner derives tenant, epoch and policy version.
// Configuration is copied without IO; it grants no recovery or health by itself.
// Install the selected native histories before enabling this profile.
type VelocityPublicationLifecycleConfiguration struct {
	WorkerActorID identity.SubjectID
	PolicyID      string
	// ReplayAudit additionally selects per-record replay auditing with this
	// same trusted worker/policy and existing canonical recovery readiness.
	// False preserves the existing publication-only profile.
	ReplayAudit bool
	// ReplayCompletion additionally records each recovery lease generation's
	// replay completion and its risk_valkey.replay_completed.v1 event in the
	// first durable covered closure, with this same trusted worker. Install
	// VelocityReplayCompletionMigrationSource first. False keeps the plain
	// covered closure.
	ReplayCompletion bool
}

func (VelocityPublicationLifecycleConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.VelocityPublicationLifecycleConfiguration(redacted)")
}
func (VelocityPublicationLifecycleConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityPublicationLifecycleConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

type velocityPublicationLifecycleState struct {
	workerActor identity.SubjectID
	policy      string
	writer           *identityoutbox.Contributor
	replayAudit      bool
	replayCompletion bool
}

func newVelocityPublicationLifecycle(c StoreConfiguration) (*velocityPublicationLifecycleState, error) {
	v := c.Velocity
	if v.RetainReplayCompletionHistory && v.PublicationLifecycle == nil && !v.RetainPublicationLifecycleHistory {
		return nil, risk.ErrInvalidPolicy
	}
	if v.PublicationLifecycle == nil && !v.RetainPublicationLifecycleHistory {
		return nil, nil
	}
	if c.DurableAdmission != nil {
		return nil, risk.ErrInvalidPolicy
	}
	if v.PublicationLifecycle == nil {
		return nil, nil
	}
	selected := *v.PublicationLifecycle
	ids := append([]string{string(selected.WorkerActorID), selected.PolicyID}, v.Tenants...)
	for _, id := range ids {
		if _, err := identity.ParseCommandID(id); err != nil {
			return nil, risk.ErrInvalidPolicy
		}
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		return nil, err
	}
	return &velocityPublicationLifecycleState{workerActor: selected.WorkerActorID, policy: selected.PolicyID, writer: writer, replayAudit: selected.ReplayAudit, replayCompletion: selected.ReplayCompletion}, nil
}

func (s *storeState) confirmVelocityPublication(ctx context.Context, lease riskpg.VelocityRecoveryLease, owned risk.VelocityLease, cut riskpg.VelocityRecoveryClosure, exported risk.VelocityClosure, publication risk.VelocityPublication) error {
	selected := s.velocityPublication
	if selected == nil {
		return s.primary.ConfirmPublication(ctx, lease, owned, cut, exported, publication)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return identity.UnavailableError{}
	}
	audit, err := s.primary.PreparePublicationAudit(ctx, lease, owned, cut, exported, publication, riskpg.VelocityPublicationAuditInput{
		CommandID: command, CorrelationID: command, WorkerActorID: selected.workerActor, PolicyID: selected.policy,
	})
	if err != nil {
		return err
	}
	original, err := s.primary.PreparePublicationLifecycle(ctx, audit, selected.writer)
	if err != nil {
		return err
	}
	// Do not prepare a replacement after ambiguity. RecoverVelocity returns no
	// store, and its existing live primary lease fences another recovery attempt.
	return s.primary.ConfirmPublicationLifecycle(ctx, original)
}

// prepareVelocityClosure closes the covered journal cut. With replay completion
// selected, the same closure transaction records this lease generation's
// completion once and stages its canonical event through the outbox owner.
func (s *storeState) prepareVelocityClosure(ctx context.Context, lease riskpg.VelocityRecoveryLease) (riskpg.VelocityRecoveryClosure, error) {
	selected := s.velocityPublication
	if selected == nil || !selected.replayCompletion {
		return s.primary.PrepareCoveredClosure(ctx, lease)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return riskpg.VelocityRecoveryClosure{}, identity.UnavailableError{}
	}
	completion, err := s.primary.PrepareReplayCompletion(ctx, lease, riskpg.VelocityReplayCompletionInput{
		CommandID: command, CorrelationID: command, WorkerActorID: selected.workerActor,
	}, selected.writer)
	if err != nil {
		return riskpg.VelocityRecoveryClosure{}, err
	}
	// Do not prepare a replacement after ambiguity: a committed completion is
	// found by its generation, and RecoverVelocity returns no store.
	return s.primary.PrepareCoveredClosureCompleted(ctx, completion)
}
