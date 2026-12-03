package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func transferPreparationTestRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.transfer-generate", SchemaID: "session-transfer-generate", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.transfer", Version: 1},
	}
}

func TestSessionTransferGenerateRegistrationIsClosed(t *testing.T) {
	want := transferPreparationTestRegistration()
	for _, variant := range []struct {
		name   string
		change func(*FeatureRegistration)
	}{
		{"exact", nil},
		{"same owner, unrelated contributor", func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.session" }},
		{"wrong schema", func(r *FeatureRegistration) { r.Operation.SchemaID = "generic-session" }},
		{"future schema", func(r *FeatureRegistration) { r.Operation.SchemaVersion++ }},
		{"anonymous source", func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			selected := want
			if variant.change != nil {
				variant.change(&selected)
			}
			owner := &featureRegistryContributor{descriptor: selected.Contributor, operations: []identity.FeatureOperation{selected.Operation}}
			_, err := NewContributorRegistry([]Contributor{owner})
			if (err == nil) != (variant.change == nil) {
				t.Fatal("transfer generation did not retain its exact owner and scope", err)
			}
		})
	}
}

func transferPreparationTestPlans(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, initial, final := sessionTokenProofPreparationFixture(t)
	exact := transferPreparationTestRegistration()
	b.OperationID, b.SchemaID, b.SchemaVersion = exact.Operation.OperationID, exact.Operation.SchemaID, exact.Operation.SchemaVersion
	b.RecordID = "original-session"
	for _, plan := range []*CommandPlan{&initial, &final} {
		*plan.Feature = exact
		plan.Contributors[3] = exact.Contributor
		plan.SubjectType = "session"
		plan.Audits[0].EventType = exact.Operation.OperationID
		plan.Audits[0].BindingDigest = securityAuditScopeDigest(b, &exact.Operation, plan.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
		plan.Lifecycle.EventType = "session.transfer.generated.v1"
	}
	final.CapabilityIssuance.Grants[0].Purpose = "identity.session.transfer-consume"
	return b, initial, final
}

func TestSessionTransferGenerateAttachesOnlyItsOriginalSingleUseProof(t *testing.T) {
	b, original, final := transferPreparationTestPlans(t)
	if !preparationFinalDeclaration(b, original, final) {
		t.Error("the prepared source cannot attach its dedicated one-use transfer proof")
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.CommandBinding, *CommandPlan, *CommandPlan)
	}{
		{"no proof", func(_ *identity.CommandBinding, _ *CommandPlan, f *CommandPlan) {
			f.CapabilityIssuance = nil
			f.Contributors = f.Contributors[:5]
		}},
		{"wrong proof", func(_ *identity.CommandBinding, _ *CommandPlan, f *CommandPlan) {
			f.CapabilityIssuance.Grants[0].Purpose = "identity.oauth-server.session-token"
		}},
		{"two uses", func(_ *identity.CommandBinding, _ *CommandPlan, f *CommandPlan) {
			f.CapabilityIssuance.Grants[0].MaxUses = 2
		}},
		{"recipient override", func(_ *identity.CommandBinding, _ *CommandPlan, f *CommandPlan) {
			f.CapabilityIssuance.RegistrationUserID = "another-user"
		}},
		{"nonhuman actor", func(b *identity.CommandBinding, _, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"different actor", func(b *identity.CommandBinding, _, _ *CommandPlan) { b.ActorID = "different-user" }},
		{"absent command counters", func(_ *identity.CommandBinding, p, f *CommandPlan) {
			p.CommandCounters, f.CommandCounters = nil, nil
			p.Contributors = p.Contributors[:4]
			f.Contributors = append(f.Contributors[:4], f.Contributors[5])
		}},
		{"changed command counters", func(_ *identity.CommandBinding, _ *CommandPlan, f *CommandPlan) {
			f.CommandCounters.Fingerprint[0]++
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			binding, initial, changed := transferPreparationTestPlans(t)
			variant.change(&binding, &initial, &changed)
			if preparationFinalDeclaration(binding, initial, changed) {
				t.Fatal("a different owner, intent or proof was accepted")
			}
		})
	}
}

type transferPreparationTestFeature struct {
	sessionTokenProofPreparationFeature
}

func (*transferPreparationTestFeature) Descriptor() ContributorDescriptor {
	return transferPreparationTestRegistration().Contributor
}

type transferPreparationTestFinal struct{ transferPreparationTestFeature }

func (*transferPreparationTestFinal) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func TestSessionTransferGenerateRequiresPreparedExecutionAndFinalFence(t *testing.T) {
	b, initial, final := transferPreparationTestPlans(t)
	op := initial.Feature.Operation
	owner := transferPreparationTestFeature{sessionTokenProofPreparationFeature{sessionTokenCapabilityFeature{scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}}}}
	commitOwner := &transferPreparationTestFinal{owner}
	registry := func(phase Contributor) *ContributorRegistry {
		t.Helper()
		r, err := NewContributorRegistry([]Contributor{&Repository{},
			&sessionTokenCapabilityAudit{planAuditContributor{registryContributor{initial.Contributors[1]}}},
			&sessionTokenCapabilityLifecycle{planLifecycleContributor{registryContributor{initial.Contributors[2]}}},
			phase, &sessionTokenCapabilityCounter{}, &issuancePlanProbe{}})
		if err != nil {
			t.Fatal("register transfer generation", err)
		}
		return r
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op})
	coordinator, _, _ := coordinatorFixture(t)
	coordinator.registry = registry(commitOwner)
	prepared, err := coordinator.PrepareFeaturePreparationPlan(command, initial)
	if err != nil || prepared.CapabilityIssuance != nil || prepared.CommandCounters == nil || *prepared.CommandCounters != *initial.CommandCounters {
		t.Fatal("code-free transfer origin cannot retain its protected admission", err)
	}
	if _, err := coordinator.PrepareCommandPlan(b, command, initial); err == nil {
		t.Fatal("unprepared transfer bypassed issuance")
	}
	if _, err := coordinator.PrepareFeaturePreparationPlan(command, final); err == nil {
		t.Fatal("completed declaration restarted preparation")
	}
	fp := [32]byte{1}
	final.Digest, err = FeaturePlanDigest(b, fp, final)
	if err != nil {
		t.Fatal("freeze exact transfer proof plan", err)
	}
	if _, err := coordinator.registry.admitFeaturePlanMode(b, fp, final, false); err != nil {
		t.Fatal("final transfer proof could not execute", err)
	}
	if _, err := registry(&owner).admitFeaturePlanMode(b, fp, final, false); err == nil {
		t.Fatal("transfer proof could execute without a final authority fence")
	}
	if err := validateFeatureCommand(commitOwner, command, final); err != nil {
		t.Fatal("final transfer proof command rejected", err)
	}
	if err := validateFeatureCommand(&owner, command, final); err == nil {
		t.Fatal("final command omitted its final authority fence")
	}
}

func TestSessionTransferGenerateObservesOriginalUnattachedPreparation(t *testing.T) {
	b, initial, final := transferPreparationTestPlans(t)
	fp := [32]byte{1}
	declaration, err := encodeFeaturePlan(b, fp, initial)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := encodeFeaturePlan(b, fp, final)
	if err != nil {
		t.Fatal(err)
	}
	op := initial.Feature.Operation
	claim, err := prepareClaim(featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op}), fp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	until, state, profile := now.Add(time.Second), "pending", int16(3)
	observation := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:], state: &state, until: &until, now: now, preparationProfile: &profile, declaration: declaration}
	q, _ := queryInputs(b)
	receipt, err := commandReceipt(q, observation, nil)
	if err != nil || receipt.Binding != b || receipt.Outcome != identity.CommitOutcomeInProgress || receipt.RetryAfter != time.Second {
		t.Error("an exact concurrent retry lost the original command's pending outcome", err)
	}
	for _, historicalState := range []string{"pending", "aborted"} {
		stored := observation
		stored.state, stored.preparationProfile, stored.declaration = &historicalState, nil, nil
		var unavailable identity.UnavailableError
		if err := readObservedCounterPreparation(t.Context(), lostPreparationSnapshotReader{}, nil, &stored); !errors.As(err, &unavailable) {
			t.Errorf("the retained snapshot must be read for unattached %s transfer history: %v", historicalState, err)
		}
		stored.plan = issued
		if err := readObservedCounterPreparation(t.Context(), lostPreparationSnapshotReader{}, nil, &stored); err != nil {
			t.Errorf("attached transfer history does not need a declaration read: %v", err)
		}
	}
	bad := []commandObservation{observation, observation, observation}
	bad[0].declaration = issued
	ordinary := int16(4)
	bad[1].preparationProfile = &ordinary
	bad[2].declaration = nil
	for _, candidate := range bad {
		if receipt, err := commandReceipt(q, candidate, nil); err == nil || receipt.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("foreign or already issued preparation was accepted as an original")
		}
	}
}
