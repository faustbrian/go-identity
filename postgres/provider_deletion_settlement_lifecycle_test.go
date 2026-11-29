package postgres

import (
	"context"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func providerDeletionSettlementTestOperation() identity.FeatureOperation {
	return identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.provider-deletion.settle",
		SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement:  identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential,
	}
}

func providerDeletionSettlementLifecycleWork(t *testing.T) (Work, *providerDeletionLifecycleParticipant, identity.Command) {
	t.Helper()
	w, owner, command := providerDeletionLifecycleWork(t, providerDeletionSettlementTestOperation(), "enterprise_provider.deleted.v1")
	owner.descriptor = ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}
	w.state.feature.Contributor = owner.descriptor
	spec, _ := command.Feature()
	spec.Fields = []identity.FeatureField{
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider-a"}},
		{Name: "provider.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AQEBAQEBAQEBAQEBAQEBAQ"}},
		{Name: "provider.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
	}
	command = featureCodecCommand(t, spec)
	w.state.featureApplyCommand = &command
	return w, owner, command
}

func TestProviderDeletionSettlementBindsOriginalCascadeToTerminalEvent(t *testing.T) {
	w, owner, command := providerDeletionSettlementLifecycleWork(t)
	cascadeID := identity.CascadeID("AQEBAQEBAQEBAQEBAQEBAQ")
	eventID, err := w.StageProviderDeletionSettlement(t.Context(), owner, command, cascadeID, 1)
	if err != nil || eventID == "" || w.state.lifecycle.record != nil || w.state.sqlStarted {
		t.Fatal("binding must return correlation without staging or SQL", err)
	}
	w.state.featureInvocation, w.state.featureApplyCommand = nil, nil
	w.state.featureApplying = false
	if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err != nil {
		t.Fatal(err)
	}
	records, err := w.StagedLifecycle()
	if err != nil || len(records) != 1 {
		t.Fatal("terminal lifecycle unavailable to the existing outbox phase", err)
	}
	r := records[0]
	if r.ID != eventID || r.CascadeID != cascadeID || r.CascadeGeneration != 1 ||
		r.EventType != "enterprise_provider.deleted.v1" || r.EventIndex != 4 ||
		r.SubjectType != "sso_provider" || r.SubjectID != "provider-a" ||
		r.BeforeVersion != 3 || r.AfterVersion != 4 || r.CommandID != w.state.binding.CommandID ||
		r.TenantID != w.state.binding.TenantID || r.UserID != w.state.binding.UserID ||
		r.OperationID != "identity.sso.provider-deletion.settle" || r.OccurredAt != providerDeletionLifecycleTime() {
		t.Fatalf("settlement did not preserve the declared terminal event and original cascade: %#v", r)
	}
	if w.state.generation == r.CascadeGeneration {
		t.Fatal("fixture must distinguish command reservation generation from cascade generation")
	}
	other, otherOwner, otherCommand := providerDeletionSettlementLifecycleWork(t)
	againID, err := other.StageProviderDeletionSettlement(t.Context(), otherOwner, otherCommand, cascadeID, 1)
	if err != nil || againID != eventID {
		t.Fatal("same command and lifecycle index changed deterministic correlation", err)
	}
	records[0].CascadeID, records[0].CascadeGeneration = "changed-copy", 99
	again, err := w.StagedLifecycle()
	if err != nil || again[0].CascadeID != cascadeID || again[0].CascadeGeneration != 1 {
		t.Fatal("returned lifecycle copy changed the frozen settlement binding", err)
	}
}

func TestProviderDeletionSettlementRejectsMissingOrMismatchedCommandFields(t *testing.T) {
	for _, mode := range []string{
		"missing-provider", "empty-provider", "foreign-provider", "provider-kind",
		"missing-cascade", "empty-cascade", "foreign-cascade", "cascade-kind", "noncanonical-cascade",
		"missing-generation", "zero-generation", "future-generation", "reservation-generation", "generation-kind",
	} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := providerDeletionSettlementLifecycleWork(t)
			spec, _ := command.Feature()
			missing := map[string]string{
				"missing-provider": "provider.id", "missing-cascade": "provider.cascade", "missing-generation": "provider.generation",
			}[mode]
			for i, field := range spec.Fields {
				if field.Name == missing {
					spec.Fields = append(spec.Fields[:i], spec.Fields[i+1:]...)
					break
				}
			}
			for i := range spec.Fields {
				field := &spec.Fields[i]
				switch {
				case field.Name == "provider.id" && mode == "empty-provider":
					field.Value.Text = ""
				case field.Name == "provider.id" && mode == "foreign-provider":
					field.Value.Text = "provider-b"
				case field.Name == "provider.id" && mode == "provider-kind":
					field.Value = identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte("provider-a")}
				case field.Name == "provider.cascade" && mode == "empty-cascade":
					field.Value.Text = ""
				case field.Name == "provider.cascade" && mode == "foreign-cascade":
					field.Value.Text = "AgICAgICAgICAgICAgICAg"
				case field.Name == "provider.cascade" && mode == "cascade-kind":
					field.Value = identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte("AQEBAQEBAQEBAQEBAQEBAQ")}
				case field.Name == "provider.cascade" && mode == "noncanonical-cascade":
					field.Value.Text = "AQEBAQEBAQEBAQEBAQEBAR"
				case field.Name == "provider.generation" && mode == "zero-generation":
					field.Value.Uint64 = 0
				case field.Name == "provider.generation" && mode == "future-generation":
					field.Value.Uint64 = 2
				case field.Name == "provider.generation" && mode == "reservation-generation":
					field.Value.Uint64 = w.state.generation
				case field.Name == "provider.generation" && mode == "generation-kind":
					field.Value = identity.FeatureValue{Kind: identity.FeatureInt64, Int64: 1}
				}
			}
			command = featureCodecCommand(t, spec)
			w.state.featureApplyCommand = &command
			eventID, err := w.StageProviderDeletionSettlement(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ", 1)
			if err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted || w.state.lifecycle.record != nil {
				t.Fatal("malformed original settlement fields returned correlation or left Work usable")
			}
		})
	}
}

func TestProviderDeletionSettlementRejectsUnownedOrOffPhaseBinding(t *testing.T) {
	for _, mode := range []string{
		"empty-id", "zero-id", "malformed-id", "noncanonical-id", "foreign-id", "zero-generation", "future-generation", "reservation-generation",
		"foreign-owner", "nil-owner", "returned", "admission-only", "commit-phase", "missing-original", "reconstructed-command",
		"nil-context", "cancelled-context", "closed-work", "expired-work", "failed-work",
		"wrong-descriptor-owner", "wrong-descriptor-contract", "future-descriptor", "wrong-operation-owner", "admission-operation", "unrelated-operation",
		"wrong-schema", "future-schema", "omitted-record", "anonymous-subject", "snapshot-import", "unchanged-version-policy",
		"wrong-subject", "wrong-binding", "missing-plan", "requested-event", "unrelated-event", "zero-predecessor", "overflow-predecessor", "wrong-successor", "already-materialized",
	} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := providerDeletionSettlementLifecycleWork(t)
			participant, candidate, ctx := FeatureExecutionContributor(owner), command, context.Context(t.Context())
			id, generation := identity.CascadeID("AQEBAQEBAQEBAQEBAQEBAQ"), uint64(1)
			switch mode {
			case "empty-id":
				id = ""
			case "zero-id":
				id = "AAAAAAAAAAAAAAAAAAAAAA"
			case "malformed-id":
				id = "not-a-cascade"
			case "noncanonical-id":
				id = "AQEBAQEBAQEBAQEBAQEBAR"
			case "foreign-id":
				id = "AgICAgICAgICAgICAgICAg"
			case "zero-generation":
				generation = 0
			case "future-generation":
				generation = 2
			case "reservation-generation":
				generation = w.state.generation
			case "foreign-owner":
				participant = &providerDeletionLifecycleParticipant{descriptor: owner.descriptor}
			case "nil-owner":
				participant = nil
			case "returned":
				w.state.featureInvocation = nil
			case "admission-only":
				w.state.featureApplying = false
			case "commit-phase":
				w.state.featureCommitting = true
			case "missing-original":
				w.state.featureApplyCommand = nil
			case "reconstructed-command":
				spec, _ := command.Feature()
				candidate = featureCodecCommand(t, spec)
			case "nil-context":
				ctx = nil
			case "cancelled-context":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "closed-work":
				w.state.closed = true
			case "expired-work":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				w.state.ctx = cancelled
			case "failed-work":
				w.state.failed = invalidWork()
			case "wrong-descriptor-owner":
				w.state.feature.Contributor.Owner = "sso/other/postgres"
			case "wrong-descriptor-contract":
				w.state.feature.Contributor.ContractID = "identity.sso.providers"
			case "future-descriptor":
				w.state.feature.Contributor.Version++
			case "wrong-operation-owner":
				w.state.feature.Operation.Owner = "sso/oidc"
			case "admission-operation":
				w.state.feature.Operation.OperationID = "identity.sso.provider.delete"
			case "unrelated-operation":
				w.state.feature.Operation.OperationID = "identity.sso.provider.disable"
			case "wrong-schema":
				w.state.feature.Operation.SchemaID = "sso-provider-delete-v1"
			case "future-schema":
				w.state.feature.Operation.SchemaVersion++
			case "omitted-record":
				w.state.feature.Operation.RecordRequirement = identity.FeatureRecordOmitted
			case "anonymous-subject":
				w.state.feature.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
			case "snapshot-import":
				w.state.feature.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
			case "unchanged-version-policy":
				w.state.feature.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
			case "wrong-subject":
				w.state.subjectType = "enterprise_provider"
			case "wrong-binding":
				w.state.binding.RecordID = "provider-b"
			case "missing-plan":
				w.state.lifecycle = nil
			case "requested-event":
				w.state.lifecycle.plan.EventType = "enterprise_provider.deletion_requested.v1"
			case "unrelated-event":
				w.state.lifecycle.plan.EventType = "enterprise_provider.disabled.v1"
			case "zero-predecessor":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = 0, 1
			case "overflow-predecessor":
				w.state.lifecycle.plan.BeforeVersion, w.state.lifecycle.plan.AfterVersion = math.MaxUint64, 0
			case "wrong-successor":
				w.state.lifecycle.plan.AfterVersion++
			case "already-materialized":
				w.state.lifecycle.record = &StagedLifecycle{}
			}
			eventID, err := w.StageProviderDeletionSettlement(ctx, participant, candidate, id, generation)
			if err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted {
				t.Fatal("invalid settlement returned correlation or left Work usable")
			}
		})
	}
	if eventID, err := (Work{}).StageProviderDeletionSettlement(t.Context(), nil, identity.Command{}, "", 0); err == nil || eventID != "" {
		t.Fatal("zero Work accepted a settlement binding")
	}
}

func TestProviderDeletionSettlementDuplicatePoisonsSharedWork(t *testing.T) {
	w, owner, command := providerDeletionSettlementLifecycleWork(t)
	copyOfWork := w
	if _, err := w.StageProviderDeletionSettlement(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ", 1); err != nil {
		t.Fatal(err)
	}
	eventID, err := copyOfWork.StageProviderDeletionSettlement(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ", 1)
	if err == nil || eventID != "" || w.usable() == nil || w.state.sqlStarted {
		t.Fatal("duplicate settlement through a Work copy left the shared transaction usable")
	}
	if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err == nil || w.state.lifecycle.record != nil {
		t.Fatal("ignored duplicate still materialized a terminal event")
	}
}

func TestProviderDeletionSettlementRequiresBindingForReservedTerminalEvent(t *testing.T) {
	for _, purpose := range []string{"identity.sso.provider-deletion.settle", "identity.sso.provider.disable", "identity.session.fixture"} {
		t.Run(purpose, func(t *testing.T) {
			operation := providerDeletionSettlementTestOperation()
			operation.OperationID = purpose
			w, _, _ := providerDeletionLifecycleWork(t, operation, "enterprise_provider.deleted.v1")
			if err := w.StageLifecycle(4, providerDeletionLifecycleTime()); err == nil || w.usable() == nil || w.state.lifecycle.record != nil || w.state.sqlStarted {
				t.Fatal("unbound reserved terminal event reached outbox materialization")
			}
		})
	}
}

func TestProviderDeletionSettlementRejectsLifecyclePlanChangedAfterBinding(t *testing.T) {
	for _, mode := range []string{"event", "index", "predecessor", "successor"} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command := providerDeletionSettlementLifecycleWork(t)
			if _, err := w.StageProviderDeletionSettlement(t.Context(), owner, command, "AQEBAQEBAQEBAQEBAQEBAQ", 1); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "event":
				w.state.lifecycle.plan.EventType = "enterprise_provider.disabled.v1"
			case "index":
				w.state.lifecycle.plan.EventIndex++
			case "predecessor":
				w.state.lifecycle.plan.BeforeVersion--
			case "successor":
				w.state.lifecycle.plan.AfterVersion++
			}
			if err := w.StageLifecycle(w.state.lifecycle.plan.EventIndex, providerDeletionLifecycleTime()); err == nil || w.usable() == nil || w.state.lifecycle.record != nil || w.state.sqlStarted {
				t.Fatal("changed lifecycle plan reused frozen settlement correlation")
			}
		})
	}
}
