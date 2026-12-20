package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// recordVelocityReplay receives only the current recovery loop's actual native
// acknowledgement. The primary owns its authentication, original replay order,
// audit record and durable progress in one existing transaction. No native IO
// spans that transaction and no second progress or health authority is created.
func (s *storeState) recordVelocityReplay(ctx context.Context, lease riskpg.VelocityRecoveryLease, owned risk.VelocityLease, ack risk.VelocityAcknowledgement) error {
	selected := s.velocityPublication
	if selected == nil || !selected.replayAudit {
		return s.primary.RecordApplied(ctx, lease, owned, ack)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return identity.UnavailableError{}
	}
	original, err := s.primary.PrepareReplayAudit(ctx, lease, owned, ack, riskpg.VelocityReplayAuditInput{
		CommandID: command, CorrelationID: command, WorkerActorID: selected.workerActor, PolicyID: selected.policy,
	})
	if err != nil {
		return err
	}
	// Do not allocate a replacement or resend after failure/ambiguity. The
	// existing RecoverVelocity owner returns no store and retains its live lease.
	return s.primary.RecordAppliedAudited(ctx, original)
}
