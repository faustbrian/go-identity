package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func sessionBearerCounterCommand(t *testing.T, operation string, commandID identity.CommandID) identity.Command {
	t.Helper()
	schema := "session-bearer-authorize"
	if operation == "identity.session.bearer-issue" {
		schema = "session-bearer-issue"
	}
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	binding := identity.CommandBinding{CommandID: commandID, TenantID: identity.TenantID("counter-tenant"), UserID: identity.UserID("subject"), ActorID: identity.ActorID("subject"), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "policy", PolicyVersion: 1, RecordID: "original-source-session", CorrelationID: string(commandID)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestSessionBearerCountersPreserveOriginalNativeBinding(t *testing.T) {
	repository, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
	subject := risk.Subject{Actor: "subject", Resource: "original-source-session", Network: "2001:db8::1"}
	for _, operation := range []string{"identity.session.bearer-authorize", "identity.session.bearer-issue"} {
		t.Run(operation, func(t *testing.T) {
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			original := sessionBearerCounterCommand(t, operation, id)
			originalSpec, _ := original.Feature()
			mapped, plan, err := repository.PrepareCommandCounters(original, subject, at)
			if err != nil || plan.PolicyVersion != 3 || plan.Fingerprint == ([32]byte{}) {
				t.Fatal("bearer operation cannot prepare its protected native counter plan", err)
			}
			spec, ok := mapped.Feature()
			if !ok || spec.Binding != originalSpec.Binding || spec.Operation != originalSpec.Operation {
				t.Fatal("counter mapping changed the original typed command binding")
			}
			if repository.ValidateCommandCounters(mapped, plan) != nil || repository.ValidateCommandCounters(original, plan) == nil {
				t.Fatal("counter plan failed to require the original prepared command")
			}
			restored, err := repository.restoreCounter(mapped, plan)
			if err != nil || restored.subject != subject || restored.scope.Operation != risk.Action(operation) || restored.scope.Tenant != string(originalSpec.Binding.TenantID) || restored.scope.Attempt != string(id) || restored.current.Phase != risk.ReserveWithCommand || restored.current.PreparedAt != at || restored.validateAt(at) != nil {
				t.Fatal("native restoration lost original actor, source, tenant, command or time", err)
			}
			if restored.validateAt(at.Add(15*time.Minute)) == nil || restored.validateAt(at.Add(-identity.MaximumStampLead-time.Microsecond)) == nil || restored.validateAt(at.Add(-100*time.Millisecond)) != nil {
				t.Fatal("native restoration renewed or predated the original counter evidence")
			}
			if _, _, err := repository.PrepareCommandCounters(mapped, subject, at); err == nil {
				t.Fatal("already prepared bearer counters acquired a second projection")
			}
			for _, mutate := range []func(*risk.Subject){
				func(s *risk.Subject) { s.Actor = "other-actor" },
				func(s *risk.Subject) { s.Resource = "another-source-session" },
				func(s *risk.Subject) { s.Network = "::" },
			} {
				changed := subject
				mutate(&changed)
				if _, _, err := repository.PrepareCommandCounters(original, changed, at); err == nil {
					t.Fatal("native preparation accepted an unbound or invalid trusted dimension")
				}
			}
			for _, mutate := range []func(*identity.FeatureCommandSpec){
				func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other-tenant" },
				func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other-actor" },
				func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "another-source-session" },
				func(s *identity.FeatureCommandSpec) {
					changedID, err := identity.NewCommandID()
					if err != nil {
						t.Fatal(err)
					}
					s.Binding.CommandID = changedID
				},
				func(s *identity.FeatureCommandSpec) {
					for i := range s.Fields {
						if s.Fields[i].Name == "counter.network" {
							s.Fields[i].Value.Text = "2001:db8::2"
						}
					}
				},
			} {
				changed, _ := mapped.Feature()
				mutate(&changed)
				altered, err := identity.NewFeatureCommand(changed)
				if err != nil {
					t.Fatal("invalid changed-binding fixture", err)
				}
				if repository.ValidateCommandCounters(altered, plan) == nil {
					t.Fatal("bearer counter plan accepted changed original binding")
				}
			}
		})
	}
}

func TestSessionBearerAuthorizeAndIssueHaveSeparateNativeCounterPlans(t *testing.T) {
	repository, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
	subject := risk.Subject{Actor: "subject", Resource: "original-source-session", Network: "2001:db8::1"}
	var commands []identity.Command
	var plans []identitypostgres.CommandCounterPlan
	var bindings []risk.CounterBinding
	for _, operation := range []string{"identity.session.bearer-authorize", "identity.session.bearer-issue"} {
		original := sessionBearerCounterCommand(t, operation, id)
		mapped, plan, err := repository.PrepareCommandCounters(original, subject, at)
		if err != nil {
			t.Fatal("distinct bearer operation cannot prepare its own native counters", err)
		}
		restored, err := repository.restoreCounter(mapped, plan)
		if err != nil {
			t.Fatal(err)
		}
		commands = append(commands, mapped)
		plans = append(plans, plan)
		bindings = append(bindings, restored.current)
	}
	if plans[0].Fingerprint == plans[1].Fingerprint || repository.ValidateCommandCounters(commands[0], plans[1]) == nil || repository.ValidateCommandCounters(commands[1], plans[0]) == nil {
		t.Fatal("authorize and issue reused one another's native counter plan")
	}
	for i, target := range bindings[0].Targets {
		if target.Keys[0] == bindings[1].Targets[i].Keys[0] {
			t.Fatal("authorize and issue shared a protected counter charge namespace")
		}
	}
}
