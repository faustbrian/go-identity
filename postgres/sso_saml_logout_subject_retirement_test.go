package postgres

import (
	"encoding/base64"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

type samlLogoutSubjectRetirementParticipant struct{ scopeFeatureParticipant }

func (*samlLogoutSubjectRetirementParticipant) Descriptor() ContributorDescriptor {
	return SSOSAMLLogoutSubjectRetirementDescriptor()
}

func TestSSOSAMLLogoutSubjectRevocationUsesBoundedCommandScan(t *testing.T) {
	var observed commandObservation
	version := int64(1)
	if err := observed.scan(func(dest ...any) error {
		if !workDestinations(dest) {
			t.Fatal("the historical receipt scan requires destinations denied by Work")
		}
		*(dest[7].(**int64)) = &version
		return nil
	}); err != nil || observed.resultVersion == nil || *observed.resultVersion != 1 {
		t.Fatal("cannot read the canonical receipt version through Work", err)
	}
}

func TestSSOSAMLLogoutSubjectRevocationRejectsAlteredOrForeignWork(t *testing.T) {
	for _, mode := range []string{"different user", "different session", "different command", "foreign owner", "not applying", "different subject"} {
		t.Run(mode, func(t *testing.T) {
			op := SSOSAMLLogoutSubjectRetirementOperation()
			binding := codecBinding()
			binding.ActorID = identity.ActorID(binding.UserID)
			binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
			binding.RecordID = "AgICAgICAgICAgICAgICAg"
			expected := SSOSAMLLogoutSubjectRevocation{UserID: "original-user", SessionID: "original-session", CommandID: "AwMDAwMDAwMDAwMDAwMDAw"}
			fields, err := expected.Fields()
			if err != nil {
				t.Fatal(err)
			}
			credential := [32]byte{1}
			command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields},
				authentication.NewBearerCredential(base64.RawURLEncoding.EncodeToString(credential[:])))
			if err != nil {
				t.Fatal(err)
			}
			participant := &samlLogoutSubjectRetirementParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}}
			registration := &FeatureRegistration{Operation: op, Contributor: participant.Descriptor()}
			lifecycle := SSOSAMLLogoutSubjectRetirementLifecycle()
			plan := &admittedKernelPlan{binding: binding, feature: registration, lifecycle: &lifecycle, fingerprint: [32]byte{1}}
			work := Work{state: &workState{ctx: t.Context(), binding: binding, generation: 1, subjectType: "sso_saml_logout_subject",
				featureInvocation: participant, feature: registration, lifecycle: &workLifecycle{plan: lifecycle},
				featureApplying: true, featureApplyCommand: &command,
				execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 1}}}}}
			owner := FeatureExecutionContributor(participant)
			switch mode {
			case "different user":
				expected.UserID = "another-user"
			case "different session":
				expected.SessionID = "another-session"
			case "different command":
				expected.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "foreign owner":
				owner = &samlLogoutSubjectRetirementParticipant{participant.scopeFeatureParticipant}
			case "not applying":
				work.state.featureApplying = false
			case "different subject":
				work.state.subjectType = "session"
			}
			if err := work.RequireSSOSAMLLogoutSubjectLocalRevocation(t.Context(), owner, command, expected); err == nil ||
				work.state.sqlStarted || work.usable() == nil {
				t.Fatal("altered or foreign invocation reached the historical SQL read or left Work usable")
			}
		})
	}
}
