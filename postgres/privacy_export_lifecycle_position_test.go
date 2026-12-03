package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type privacyPositionProbe struct{ privacyCutProbe }

func (*privacyPositionProbe) CapturePrivacyExportFragment(context.Context, PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	return PrivacyExportFragmentCapture{}, identity.UnavailableError{}
}

func TestPrivacyExportTrackedPositionRejectsUntrackedOrForeignWorkBeforeReading(t *testing.T) {
	for _, mode := range []string{"tracking-off", "journal", "foreign", "closed", "unbound-fragment"} {
		for _, fragment := range []bool{false, true} {
			if !fragment && mode == "unbound-fragment" {
				continue
			}
			suffix := "/cut"
			if fragment {
				suffix = "/fragment"
			}
			t.Run(mode+suffix, func(t *testing.T) {
				w, _, _ := privacyCutFixture(t)
				p := &privacyPositionProbe{privacyCutProbe{owner: "identity/session", position: 1}}
				capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
				w.state.privacyAllocation.cutCapture = capture
				w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: mode != "tracking-off"}}
				projection := identity.PrivacyExportStagedSubjectV1
				if mode == "journal" {
					projection = identity.PrivacyExportSubjectJournalV1
				}
				cut := PrivacyExportCutWork{state: &privacyCutInvocation{
					work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: mode != "closed",
					projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/session", ProjectionID: projection},
				}}
				binding := identity.PrivacyExportContributorBindingV1{
					ContributorID: "identity/session", ContractMajor: 1, ProjectionID: projection,
					Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 10},
				}
				if mode == "unbound-fragment" {
					binding.Checkpoint.Position = 0
				}
				queryOwner := p
				if mode == "foreign" {
					queryOwner = &privacyPositionProbe{privacyCutProbe{owner: p.owner, position: p.position}}
				}
				var position uint64
				var err error
				if fragment {
					h := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: cut, binding: binding}}
					position, err = h.ReadTrackedLifecyclePosition(t.Context(), queryOwner)
				} else {
					position, err = cut.ReadTrackedLifecyclePosition(t.Context(), queryOwner)
				}
				if err == nil || position != 0 || w.state.failed == nil || w.state.sqlStarted {
					t.Fatal("ineligible contributor did not fail before reading or left Work usable", err)
				}
			})
		}
	}
}
