package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func accountSetSelectionPlan(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b, p, _ := sessionTokenProofPreparationFixture(t)
	registration := FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.account-set", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.select-active", SchemaID: "session-select-active", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
	b.OperationID, b.SchemaID, b.SchemaVersion = registration.Operation.OperationID, registration.Operation.SchemaID, registration.Operation.SchemaVersion
	b.ActorID, b.UserID, b.RecordID = "ordinary-source", "ordinary-target", "browser-container"
	p.Feature, p.Contributors[3] = &registration, registration.Contributor
	p.SubjectType = "session_set"
	p.Lifecycle.EventType, p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = "session.account-set.selected.v1", 2, 3
	p.Audits[0].EventType, p.Audits[0].RetentionClass = b.OperationID, "protected"
	p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &registration.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	return b, p
}

func TestSessionAccountSetPlanRetainsExactTransitionAndOwner(t *testing.T) {
	b, p := accountSetSelectionPlan(t)
	var fingerprint = [32]byte{51}
	wire, err := encodeFeaturePlan(b, fingerprint, p)
	if err != nil {
		t.Fatal("exact native selection cannot enter the command journal", err)
	}
	decoded, err := decodeFeaturePlan(b, fingerprint, wire)
	if err != nil || decoded.Feature == nil || *decoded.Feature != *p.Feature || decoded.Lifecycle == nil || *decoded.Lifecycle != *p.Lifecycle {
		t.Fatal("historical decoding changed the selected transition", err)
	}
	owner := &featureRegistryContributor{descriptor: p.Feature.Contributor, operations: []identity.FeatureOperation{p.Feature.Operation}}
	if _, err := NewContributorRegistry([]Contributor{owner}); err != nil {
		t.Fatal("exact account-set owner could not register", err)
	}
	for _, variant := range []struct {
		label  string
		change func(*FeatureRegistration)
	}{
		{"generic owner", func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.session" }},
		{"generic schema", func(r *FeatureRegistration) { r.Operation.SchemaID = "generic-session" }},
		{"generic action", func(r *FeatureRegistration) { r.Operation.OperationID = "identity.session.unrelated" }},
		{"future version", func(r *FeatureRegistration) { r.Operation.SchemaVersion++ }},
	} {
		t.Run(variant.label, func(t *testing.T) {
			changed := *p.Feature
			variant.change(&changed)
			owner := &featureRegistryContributor{descriptor: changed.Contributor, operations: []identity.FeatureOperation{changed.Operation}}
			if _, err := NewContributorRegistry([]Contributor{owner}); err == nil {
				t.Fatal("an alias was admitted for the protected account-set command")
			}
		})
	}
}

func TestSessionAccountSetPlanRequiresProtectedUserTransition(t *testing.T) {
	for _, variant := range []struct {
		label  string
		change func(*identity.CommandBinding, *CommandPlan)
	}{
		{"without counters", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CommandCounters, p.Contributors = nil, p.Contributors[:4]
		}},
		{"nonhuman actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectAPIKey }},
		{"wrong subject", func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "session" }},
		{"wrong lifecycle", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "session.unrelated.v1" }},
		{"wrong audit", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventType = "identity.session.unrelated" }},
		{"create via selection", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 0, 1
		}},
		{"cross-user no-op", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion = p.Lifecycle.BeforeVersion }},
	} {
		t.Run(variant.label, func(t *testing.T) {
			b, p := accountSetSelectionPlan(t)
			variant.change(&b, &p)
			if _, err := FeaturePlanDigest(b, [32]byte{51}, p); err == nil {
				t.Fatal("invalid selection reached protected command admission")
			}
		})
	}
}

func TestSessionAccountSetPlanAdmitsExplicitOwnSlotAdvanceOnly(t *testing.T) {
	for _, variant := range []struct {
		name          string
		self          bool
		event         string
		before, after uint64
		allowed       bool
	}{
		{"explicit self advance", true, "session.account-set.self-selected.v1", 2, 3, true},
		{"ordinary self advance", true, "session.account-set.selected.v1", 2, 3, false},
		{"cross-account self event", false, "session.account-set.self-selected.v1", 2, 3, false},
		{"self event without mutation", true, "session.account-set.self-selected.v1", 2, 2, false},
		{"self event without installed set", true, "session.account-set.self-selected.v1", 0, 1, false},
		{"self event skips a version", true, "session.account-set.self-selected.v1", 2, 4, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			b, p := accountSetSelectionPlan(t)
			if variant.self {
				b.UserID = identity.UserID(b.ActorID)
			}
			p.Lifecycle.EventType, p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = variant.event, variant.before, variant.after
			p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &p.Feature.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
			fingerprint := [32]byte{51}
			encoded, err := encodeFeaturePlan(b, fingerprint, p)
			if (err == nil) != variant.allowed {
				t.Fatal("explicit self-selection plan got the wrong admission", err)
			}
			if err == nil {
				decoded, err := decodeFeaturePlan(b, fingerprint, encoded)
				if err != nil || decoded.Lifecycle == nil || *decoded.Lifecycle != *p.Lifecycle {
					t.Fatal("retained plan lost the explicit account selection", err)
				}
			}
		})
	}
}

func TestSessionAccountSetPlanAdmitsOnlyOwnedCreationEnrollmentAndNoOp(t *testing.T) {
	for _, operation := range []struct {
		name          string
		registration  FeatureRegistration
		before, after uint64
		self          bool
		event         string
	}{
		{"create", SessionAccountSetEnrollRegistration(), 0, 1, true, "session.account-set.enrolled.v1"},
		{"enroll", SessionAccountSetEnrollRegistration(), 1, 2, false, "session.account-set.enrolled.v1"},
		{"already active", SessionAccountSetSelectRegistration(), 2, 2, true, "session.account-set.selected.v1"},
	} {
		t.Run(operation.name, func(t *testing.T) {
			b, p := accountSetSelectionPlan(t)
			op := operation.registration.Operation
			b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
			if operation.self {
				b.UserID = identity.UserID(b.ActorID)
			}
			p.Feature = &operation.registration
			p.Lifecycle.EventType, p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = operation.event, operation.before, operation.after
			p.Audits[0].EventType = b.OperationID
			p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &op, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
			if _, err := FeaturePlanDigest(b, [32]byte{51}, p); err != nil {
				t.Fatal("original account-set transition was not admitted", err)
			}
		})
	}
}

type accountSetTestParticipant struct{ scopeFeatureParticipant }

func (*accountSetTestParticipant) Descriptor() ContributorDescriptor {
	return sessionAccountSetDescriptor()
}

type accountSetTestCurrentParticipant struct{ accountSetTestParticipant }

func (*accountSetTestCurrentParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func TestSessionAccountSetPlanRequiresPreCommitCurrentCheck(t *testing.T) {
	b, p := accountSetSelectionPlan(t)
	fingerprint := [32]byte{51}
	var err error
	p.Digest, err = FeaturePlanDigest(b, fingerprint, p)
	if err != nil {
		t.Fatal(err)
	}
	owner := accountSetTestParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{p.Feature.Operation}}}
	for _, required := range []bool{false, true} {
		var phase Contributor = &owner
		if required {
			phase = &accountSetTestCurrentParticipant{owner}
		}
		r, err := NewContributorRegistry([]Contributor{&Repository{},
			&sessionTokenCapabilityAudit{planAuditContributor{registryContributor{p.Contributors[1]}}},
			&sessionTokenCapabilityLifecycle{planLifecycleContributor{registryContributor{p.Contributors[2]}}},
			phase, &sessionTokenCapabilityCounter{}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.admitFeaturePlanMode(b, fingerprint, p, false); (err == nil) != required {
			t.Fatal("active selection must have the original current authority check before commit", err)
		}
		if _, err := r.admitFeaturePlanMode(b, fingerprint, p, true); err == nil {
			t.Fatal("account-set command admitted as prepared credential work")
		}
	}
}
