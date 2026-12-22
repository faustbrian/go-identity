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
	// UnavailableLifecycle additionally withdraws a published epoch's
	// lifecycle when recovery ends it: every acquisition uses the retiring
	// acquisition, which emits risk_valkey.epoch_unavailable.v1 and the
	// retire_epoch audit with this same trusted worker and policy. Install
	// VelocityUnavailableLifecycleMigrationSource first. False keeps the plain
	// acquisition, which emits no withdrawal.
	UnavailableLifecycle bool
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
	workerActor          identity.SubjectID
	policy               string
	writer               *identityoutbox.Contributor
	replayAudit          bool
	replayCompletion     bool
	unavailableLifecycle bool
}

func newVelocityPublicationLifecycle(c StoreConfiguration) (*velocityPublicationLifecycleState, error) {
	v := c.Velocity
	if (v.RetainReplayCompletionHistory || v.RetainUnavailableLifecycleHistory) && v.PublicationLifecycle == nil && !v.RetainPublicationLifecycleHistory {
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
	return &velocityPublicationLifecycleState{workerActor: selected.WorkerActorID, policy: selected.PolicyID, writer: writer, replayAudit: selected.ReplayAudit, replayCompletion: selected.ReplayCompletion, unavailableLifecycle: selected.UnavailableLifecycle}, nil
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

// acquireVelocity takes the recovery lease. With the unavailable lifecycle
// selected it always uses the retiring acquisition, which withdraws an ended
// publication head once, with its retire_epoch audit, in the same transaction.
// An outbox outage refuses the acquisition (fail closed) rather than ending a
// publication silently; deselecting UnavailableLifecycle restores availability
// and accepts that withdrawal as missing.
func (s *storeState) acquireVelocity(ctx context.Context, tenant string, boot [16]byte) (riskpg.VelocityRecoveryLease, error) {
	selected := s.velocityPublication
	if selected == nil || !selected.unavailableLifecycle {
		return s.primary.Acquire(ctx, tenant, boot)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return riskpg.VelocityRecoveryLease{}, identity.UnavailableError{}
	}
	// A fresh command per acquisition keeps each withdrawal's outbox binding
	// distinct; a retry after ambiguity finds the head already withdrawn.
	return s.primary.AcquireRetiringLifecycle(ctx, tenant, boot, riskpg.VelocityRetirementLifecycleInput{
		CommandID: command, CorrelationID: command, WorkerActorID: selected.workerActor, PolicyID: selected.policy,
	}, selected.writer)
}
