package postgres

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOAuthReauthenticationDeniesOrdinaryCoordinatorAdmission(t *testing.T) {
	c := &Coordinator{}
	for _, operation := range []identity.FeatureOperation{OAuthRPReauthenticationStartOperation(), identity.OAuthReauthenticationOperation()} {
		t.Run(operation.OperationID, func(t *testing.T) {
			binding := codecBinding()
			binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
			binding.ActorID, binding.RecordID = identity.ActorID(binding.UserID), string(binding.CommandID)
			var invalid identity.InvalidInputError
			if _, err := c.PrepareCommandPlan(binding, identity.Command{}, CommandPlan{}); !errors.As(err, &invalid) || invalid != invalidPlan() {
				t.Fatal("ordinary plan reached the coordinator instead of selected preparation", err)
			}
			if _, _, err := c.ReserveCommand(t.Context(), binding, identity.Command{}, CommandPlan{}); !errors.As(err, &invalid) || invalid != invalidPlan() {
				t.Fatal("ordinary reservation reached the coordinator instead of selected preparation", err)
			}
		})
	}
}

func oauthReauthenticationConsumptionPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	_, plan := oauthSigninConsumptionPlanFixture(t)
	binding := codecBinding()
	op := identity.OAuthReauthenticationOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	binding.ActorID, binding.RecordID, binding.CorrelationID = identity.ActorID(binding.UserID), string(binding.CommandID), string(binding.CommandID)
	plan.Feature.Operation = op
	plan.Feature.Contributor = ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.reauthentication", Version: 1}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.SubjectType = "proof"
	plan.Capability.Purpose = OAuthReauthenticationCallbackPurpose
	plan.Lifecycle = &LifecyclePlan{EventType: "oauth.reauthenticated.v1", AfterVersion: 1}
	return binding, plan
}

func TestOAuthReauthenticationPlanConservesProtectedOriginal(t *testing.T) {
	b, p := oauthReauthenticationConsumptionPlanFixture(t)
	keyed := [32]byte{9}
	wire, err := encodeFeaturePlan(b, keyed, p)
	if err != nil {
		t.Fatal("exact protected callback cannot enlist its original grant", err)
	}
	restored, err := decodeFeaturePlan(b, keyed, wire)
	if err != nil || restored.Capability == nil || *restored.Capability != *p.Capability || restored.CommandCounters == nil || *restored.CommandCounters != *p.CommandCounters || !preparationFinalDeclaration(b, p, restored) {
		t.Fatal("restoration lost original capability or protected counter custody", err)
	}
	again, err := encodeFeaturePlan(b, keyed, restored)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatal("restoration changed the frozen plan", err)
	}
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"foreign actor": func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other" },
		"service actor": func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount },
		"wrong record":  func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "other" },
		"wrong purpose": func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability.Purpose = "identity.oauth.callback" },
		"no counters": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CommandCounters = nil
			p.Contributors = append(p.Contributors[:4:4], p.Contributors[5])
		},
		"other owner": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.oauth.signin"
		},
		"no grant": func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = nil },
		"session":  func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
	} {
		t.Run(name, func(t *testing.T) {
			badBinding, badPlan := oauthReauthenticationConsumptionPlanFixture(t)
			change(&badBinding, &badPlan)
			if _, err := encodeFeaturePlan(badBinding, keyed, badPlan); err == nil {
				t.Fatal("incomplete or foreign callback plan was accepted")
			}
		})
	}
	restored.Capability.ExpiresAt = restored.Capability.ExpiresAt.Add(time.Second)
	if preparationFinalDeclaration(b, p, restored) {
		t.Fatal("restoration renewed the original grant")
	}
}
