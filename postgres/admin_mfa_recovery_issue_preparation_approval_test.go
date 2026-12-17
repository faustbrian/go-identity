package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAdminMFARecoveryIssuePreparationApprovalRejectsForeignPhasesBeforeHistory(t *testing.T) {
	issue, capture, _, _, _ := originalRecoveryIssueApprovalFixture(t)
	spec, _ := issue.Feature()
	owner := &captureObservationNative{}
	registration := &FeatureRegistration{Operation: spec.Operation, Contributor: owner.Descriptor()}
	life := LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: 8, AfterVersion: 8}
	for _, mode := range []string{"no preparation coordinator", "apply", "commit", "returned owner", "no original command", "nil context", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			state := &workState{ctx: t.Context(), binding: spec.Binding, feature: registration,
				lifecycle: &workLifecycle{plan: life}, featureInvocation: owner, featurePreparationCommand: &issue}
			ctx := t.Context()
			switch mode {
			case "apply":
				state.featureApplying = true
			case "commit":
				state.featureCommitting = true
			case "returned owner":
				state.featureInvocation = nil
			case "no original command":
				state.featurePreparationCommand = nil
			case "nil context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			//glippy:ignore nil-flow -- The nil-context case proves preparation rejects it before opening SQL.
			if err := (Work{state: state}).RequireAdminMFARecoveryIssuePreparationApproval(ctx, owner, issue, capture); err == nil || state.sqlStarted {
				t.Fatal("foreign preparation phase reached original approval history")
			}
		})
	}
}

func TestAdminMFARecoveryIssuePreparationApprovalRejectsZeroWork(t *testing.T) {
	var w Work
	if err := w.RequireAdminMFARecoveryIssuePreparationCommand(t.Context(), nil, identity.Command{}); err == nil {
		t.Fatal("zero Work granted preparation admission")
	}
	if err := w.RequireAdminMFARecoveryIssuePreparationApproval(t.Context(), nil, identity.Command{}, identity.Command{}); err == nil {
		t.Fatal("zero Work authenticated original approval")
	}
}
