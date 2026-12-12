package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type scimStandalonePreparationLegacyWorkReader interface {
	ReadSCIMStandalonePatchLegacyPreparationPresence(context.Context, FeatureExecutionContributor, identity.Command) (bool, error)
}

func scimStandalonePreparationLegacyWorkAPI(t *testing.T, w Work) scimStandalonePreparationLegacyWorkReader {
	t.Helper()
	reader, ok := any(w).(scimStandalonePreparationLegacyWorkReader)
	if !ok {
		t.Fatal("Work cannot read native SCIM legacy preparation in its own transaction")
	}
	return reader
}

func scimStandalonePreparationLegacyTestWork(t *testing.T, operation string) (Work, *providerDeletionLifecycleParticipant, identity.Command) {
	t.Helper()
	w, owner, command := scimConnectionDeletionSettlementTestWork(t)
	if operation == "settle" {
		return w, owner, command
	}
	if operation != "scim-ack" {
		t.Fatal("unknown native SCIM read owner fixture")
	}
	spec, _ := command.Feature()
	spec.Operation = identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.scim-ack",
		SchemaID: "scim-connection-deletion-scim-ack-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	command = featureCodecCommand(t, spec)
	owner.descriptor = ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-scim-ack", Version: 1}
	owner.operations = []identity.FeatureOperation{spec.Operation}
	w.state.binding = spec.Binding
	w.state.feature.Operation, w.state.feature.Contributor = spec.Operation, owner.Descriptor()
	w.state.featureApplyCommand = &command
	w.state.execution.reservation.plan.binding = spec.Binding
	return w, owner, command
}

func TestSCIMStandalonePreparationLegacyWorkScope(t *testing.T) {
	for _, operation := range []string{"settle", "scim-ack"} {
		for _, phase := range []string{"apply", "commit"} {
			t.Run(operation+"/"+phase, func(t *testing.T) {
				testSCIMStandalonePreparationLegacyWorkScope(t, operation, phase)
			})
		}
	}
}

func testSCIMStandalonePreparationLegacyWorkScope(t *testing.T, operation, phase string) {
	for _, mode := range []string{
		"zero-work", "foreign-owner", "nil-owner", "returned", "admission-only", "missing-original",
		"reconstructed-command", "nil-context", "cancelled-context", "closed-work", "failed-work",
		"wrong-operation-owner", "wrong-operation", "wrong-schema", "future-schema", "omitted-record",
		"anonymous-subject", "wrong-version-policy", "wrong-descriptor-owner", "wrong-descriptor-contract",
		"future-descriptor", "mixed-phases", "other-native-descriptor",
	} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := scimStandalonePreparationLegacyTestWork(t, operation)
			if phase == "commit" {
				w.state.featureApplying, w.state.featureApplyCommand = false, nil
				w.state.featureCommitting, w.state.featureCommitCommand = true, &command
			}
			participant, candidate, ctx := FeatureExecutionContributor(owner), command, context.Context(t.Context())
			switch mode {
			case "zero-work":
				w = Work{}
			case "foreign-owner":
				participant = &providerDeletionLifecycleParticipant{descriptor: owner.descriptor}
			case "nil-owner":
				participant = nil
			case "returned":
				w.state.featureInvocation = nil
			case "admission-only":
				w.state.featureApplying, w.state.featureCommitting = false, false
			case "missing-original":
				w.state.featureApplyCommand, w.state.featureCommitCommand = nil, nil
			case "reconstructed-command":
				spec, _ := command.Feature()
				candidate = featureCodecCommand(t, spec)
			case "nil-context":
				ctx = nil
			case "cancelled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "closed-work":
				w.state.closed = true
			case "failed-work":
				w.state.failed = identity.UnavailableError{}
			case "wrong-operation-owner":
				w.state.feature.Operation.Owner = "other"
			case "wrong-operation":
				w.state.feature.Operation.OperationID = "identity.scim.connection-delete"
			case "wrong-schema":
				w.state.feature.Operation.SchemaID = "unrelated-v1"
			case "future-schema":
				w.state.feature.Operation.SchemaVersion++
			case "omitted-record":
				w.state.feature.Operation.RecordRequirement = identity.FeatureRecordOmitted
			case "anonymous-subject":
				w.state.feature.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
			case "wrong-version-policy":
				w.state.feature.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
			case "wrong-descriptor-owner":
				w.state.feature.Contributor.Owner = "other/postgres"
			case "wrong-descriptor-contract":
				w.state.feature.Contributor.ContractID = "unrelated"
			case "future-descriptor":
				w.state.feature.Contributor.Version++
			case "other-native-descriptor":
				if operation == "settle" {
					w.state.feature.Contributor.ContractID = "scim.connection-deletion-scim-ack"
				} else {
					w.state.feature.Contributor.ContractID = "scim.connection-deletion-settlement"
				}
			case "mixed-phases":
				w.state.featureApplying, w.state.featureCommitting = true, true
			}
			present, err := scimStandalonePreparationLegacyWorkAPI(t, w).ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, participant, candidate)
			if present || err == nil {
				t.Fatal("unowned or off-phase read disclosed a custody result")
			}
			if mode == "cancelled-context" && !errors.Is(err, context.Canceled) {
				t.Fatal("read lost caller cancellation", err)
			}
			if w.state != nil && (w.state.sqlStarted || !w.state.closed && w.state.failed == nil) {
				t.Fatal("rejected read performed SQL or left shared Work usable")
			}
		})
	}
}
