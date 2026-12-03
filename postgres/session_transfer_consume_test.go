package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func transferConsumeFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b, p := sessionTokenCapabilityFixture(t)
	r := FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.transfer-consume", SchemaID: "session-transfer-consume", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.transfer-consumption", Version: 1},
	}
	b.OperationID, b.SchemaID, b.SchemaVersion = r.Operation.OperationID, r.Operation.SchemaID, r.Operation.SchemaVersion
	b.RecordID = "original-session"
	p.Feature, p.Contributors[3] = &r, r.Contributor
	p.SubjectType, p.Audits[0].EventType = "session", r.Operation.OperationID
	p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &r.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	p.Capability.Purpose = "identity.session.transfer-consume"
	p.Lifecycle.EventType = "session.transfer.consumed.v1"
	return b, p
}

func transferCommittedObservation(t *testing.T, b identity.CommandBinding, p CommandPlan) commandObservation {
	t.Helper()
	fp := [32]byte{1}
	claim, err := prepareClaim(featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation}), fp)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal(err)
	}
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: p.Feature.Operation, AfterVersion: 1}}
	body, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal(err)
	}
	state, class, version := "committed", "committed", int32(1)
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	return commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:], plan: wire,
		state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: body}
}

func TestSessionTransferConsumeRecoveryMatchesOriginalPlan(t *testing.T) {
	b, p := transferConsumeFixture(t)
	stored := transferCommittedObservation(t, b, p)
	c, _, _ := coordinatorFixture(t)
	c.queryPolicy = &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) { return stored, nil }
	q, caller := queryInputs(b)
	got, err := c.RecoverSessionTransferConsumption(t.Context(), q, *p.Capability, caller)
	if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Binding != b || got.Feature == nil || got.Feature.Operation != p.Feature.Operation {
		t.Fatal("original transfer did not recover its committed metadata", err)
	}
	changed := *p.Capability
	changed.ReplayDigest[1]++
	var denied identity.ForbiddenError
	if got, err := c.RecoverSessionTransferConsumption(t.Context(), q, changed, caller); !errors.As(err, &denied) || got.Binding.CommandID != "" {
		t.Fatal("same command with substituted proof disclosed history", err)
	}
	state, profile := "pending", int16(3)
	stored.state, stored.result, stored.resultVersion, stored.class = &state, nil, nil, nil
	stored.preparationProfile, stored.declaration, stored.plan = &profile, stored.plan, nil
	var calls int
	c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) { calls++; return stored, nil }
	if got, err := c.RecoverSessionTransferConsumption(t.Context(), q, changed, caller); !errors.As(err, &denied) || got.Binding.CommandID != "" || calls != 1 {
		t.Fatal("substituted proof crossed the original pending disclosure boundary", err)
	}
}

func TestSessionTransferOriginRequiresCommittedSource(t *testing.T) {
	b, _, final := transferPreparationTestPlans(t)
	observed := transferCommittedObservation(t, b, final)
	q, _ := queryInputs(b)
	q.OperationID = transferConsumeFixtureOperation
	got, original, err := sessionTransferOriginScope(q, observed, nil)
	if err != nil || got != b || original.OperationID != b.OperationID || original.CommandID != b.CommandID {
		t.Fatal("the target consent scope could not select the original committed preparation", err)
	}
	for name, change := range map[string]func(*identity.RecoveryQuery, *commandObservation){
		"wrong source": func(q *identity.RecoveryQuery, _ *commandObservation) { q.RecordID = "other" },
		"retired":      func(_ *identity.RecoveryQuery, o *commandObservation) { o.retired = true },
		"pending": func(_ *identity.RecoveryQuery, o *commandObservation) {
			pending := "pending"
			o.state, o.class, o.resultVersion, o.result = &pending, nil, nil, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			other, stored := q, observed
			change(&other, &stored)
			if got, _, err := sessionTransferOriginScope(other, stored, nil); err == nil || got != (identity.CommandBinding{}) {
				t.Fatal("another or incomplete original supplied target custody", err)
			}
		})
	}
}

const transferConsumeFixtureOperation = "identity.session.transfer-consume"

type transferConsumeProbe struct{ scopeFeatureParticipant }

func (*transferConsumeProbe) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.transfer-consumption", Version: 1}
}

type transferConsumeFinalProbe struct{ transferConsumeProbe }

func (*transferConsumeFinalProbe) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func TestSessionTransferConsumeAdmitsOnlyOriginalProofAndFinalOwner(t *testing.T) {
	b, p := transferConsumeFixture(t)
	owner := transferConsumeProbe{scopeFeatureParticipant{operations: []identity.FeatureOperation{p.Feature.Operation}}}
	registry := func(phase Contributor) *ContributorRegistry {
		t.Helper()
		r, err := NewContributorRegistry([]Contributor{&Repository{},
			&sessionTokenCapabilityAudit{planAuditContributor{registryContributor{p.Contributors[1]}}},
			&sessionTokenCapabilityLifecycle{planLifecycleContributor{registryContributor{p.Contributors[2]}}},
			phase, &sessionTokenCapabilityCounter{}, &capabilityExecutionProbe{}})
		if err != nil {
			t.Fatal("register the exact transfer native owner", err)
		}
		return r
	}
	r := registry(&transferConsumeFinalProbe{owner})
	p.Contributors = r.Descriptors()
	fp := [32]byte{1}
	wire, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal("retain the original one-use transfer plan", err)
	}
	history, err := decodeFeaturePlan(b, fp, wire)
	if err != nil || history.Capability == nil || *history.Capability != *p.Capability || history.Feature == nil || *history.Feature != *p.Feature {
		t.Fatal("original transfer history lost the proof or its operation", err)
	}
	for _, preparation := range []bool{false, true} {
		if plan, err := r.admitFeaturePlanMode(b, fp, history, preparation); err != nil || plan.capability == nil {
			t.Fatalf("select the original proof in preparation mode %v: %v", preparation, err)
		}
		if _, err := registry(&owner).admitFeaturePlanMode(b, fp, history, preparation); err == nil {
			t.Fatal("accepted transfer without final source and target checks")
		}
	}
	if !consumptionAuthenticationPreparation(history) || !preparationFinalDeclaration(b, history, history) {
		t.Fatal("prospective child cannot preserve the original transfer proof")
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation})
	if err := validateFeatureCommand(&transferConsumeFinalProbe{owner}, command, history); err != nil {
		t.Fatal("the native transfer owner fell through to another workflow's command validator", err)
	}
	if err := validateFeatureCommand(&owner, command, history); err == nil {
		t.Fatal("command validation did not require final transfer authority")
	}
	c, _, _ := coordinatorFixture(t)
	c.registry = r
	_, frozen, _, err := c.prepareRestoredFeature(b, command, history)
	if err != nil {
		t.Fatal("the internal prepared-attachment path rejected the exact plan", err)
	}
	if _, err := c.PrepareCommandPlan(b, command, history); err == nil {
		t.Error("ordinary preparation allowed a transfer reservation without a retained child")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var invalid identity.InvalidInputError
	if _, result, err := c.ReserveCommand(ctx, b, command, frozen); !errors.As(err, &invalid) || result.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("ordinary reservation did not reject before authority or I/O", err)
	}
	changed := history
	proof := *history.Capability
	changed.Capability = &proof
	proof.ReplayDigest[1]++
	if preparationFinalDeclaration(b, history, changed) {
		t.Fatal("preparation substituted the original capability")
	}
}

func TestSessionTransferConsumeRejectsOtherScopesAndProfiles(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"proof absent": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Capability = nil
			p.Contributors = p.Contributors[:5]
		},
		"other purpose": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Capability.Purpose = "identity.oauth-server.session-token"
		},
		"multi-use proof": func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability.MaxUses = 2 },
		"foreign actor":   func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other-user" },
		"service actor":   func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount },
		"no source":       func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "" },
		"no counters":     func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = nil },
		"delivery":        func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = deliveryTestPlan() },
		"other owner": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.session.transfer"
			p.Contributors[3] = p.Feature.Contributor
		},
		"future schema": func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaVersion++
			p.Feature.Operation.SchemaVersion++
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, p := transferConsumeFixture(t)
			mutate(&b, &p)
			if _, err := FeaturePlanDigest(b, [32]byte{1}, p); err == nil {
				t.Fatal("accepted a different transfer operation or proof")
			}
		})
	}
}
