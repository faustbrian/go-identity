package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAdminMFARecoveryIssuePreparationResetRejectsNonPreparationWorkWithoutReading(t *testing.T) {
	binding, reset, cascade, _, _, _ := recoveryIssueResetHistoryFixture(t)
	field, err := AdminMFARecoveryIssueOriginalResetField(binding, reset, 8, cascade, 1)
	if err != nil {
		t.Fatal(err)
	}
	op := adminMFARecoveryIssueOperation()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: binding, Operation: op, Fields: []identity.FeatureField{field},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := &captureObservationNative{}
	registration := &FeatureRegistration{Operation: op, Contributor: owner.Descriptor()}
	plan := LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: 8, AfterVersion: 8}
	for _, mode := range []string{"without coordinator", "apply callback", "commit callback", "returned owner"} {
		t.Run(mode, func(t *testing.T) {
			state := &workState{ctx: t.Context(), binding: binding, feature: registration,
				lifecycle: &workLifecycle{plan: plan}, featureInvocation: owner, featurePreparationCommand: &command}
			switch mode {
			case "apply callback":
				state.featureApplying = true
			case "commit callback":
				state.featureCommitting = true
			case "returned owner":
				state.featureInvocation = nil
			}
			work := Work{state: state}
			if err := work.RequireAdminMFARecoveryIssuePreparationReset(t.Context(), owner, command, reset, 8, cascade, 1); err == nil || state.sqlStarted {
				t.Fatal("foreign preparation reached original history")
			}
		})
	}
}
