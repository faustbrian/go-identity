package risk

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestSessionBearerIssuanceRequiresPrivilegedAdmission(t *testing.T) {
	policy := testPolicy(t)
	for _, operation := range []Action{"identity.session.bearer-authorize", "identity.session.bearer-issue"} {
		t.Run(string(operation), func(t *testing.T) {
			scope := testContext()
			scope.Operation = operation
			admission, err := policy.Admit(operation)
			if err != nil || admission.Operation != operation || admission.Preflight != "" || admission.Profile.Class != Privileged || admission.Profile.Phase != ReserveWithCommand {
				t.Fatal("bearer operation lacks protected command admission", err)
			}
			for _, signals := range [][]Signal{nil, {testSignal(scope, "status", SignalClean)}, {testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalUnavailable)}} {
				assessment, err := policy.Assess(context.Background(), scope, signals)
				if err != nil || assessment.Decision.Action != Deny {
					t.Fatal("missing or unavailable mandatory signals allowed bearer admission", err)
				}
			}
			assessment, err := policy.Assess(context.Background(), scope, []Signal{testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalClean)})
			if err != nil || assessment.Decision.Action != Allow {
				t.Fatal("clean mandatory signals cannot reach protected reservation", err)
			}
		})
	}
}

func TestSessionBearerCountersBindOriginalSourceAndSeparateOperations(t *testing.T) {
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: testPolicy(t), Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	scope := testContext()
	subject := Subject{Actor: "actor", Resource: "original-source-session", Network: "2001:db8::1"}
	var bindings []CounterBinding
	for _, operation := range []Action{"identity.session.bearer-authorize", "identity.session.bearer-issue", "identity.session.transfer-generate", "identity.oauth-server.session-token"} {
		scope.Operation = operation
		command, err := counters.Prepare(scope, subject, scope.Now)
		if err != nil {
			t.Fatal("canonical credential operation cannot prepare protected counters", operation, err)
		}
		binding := command.Bindings()
		dimensions := []Dimension{TenantDimension, ActorDimension, ResourceDimension, NetworkDimension}
		if binding.Operation != operation || binding.Phase != ReserveWithCommand || len(binding.Targets) != len(dimensions) || counters.Validate(command, scope, subject, scope.Now) != nil {
			t.Fatal("counter command lost original protected scope", operation)
		}
		for i, dimension := range dimensions {
			if binding.Targets[i].Dimension != dimension {
				t.Fatalf("counter target %d is %q; want %q", i, binding.Targets[i].Dimension, dimension)
			}
		}
		for _, previous := range bindings {
			if binding.Fingerprint == previous.Fingerprint {
				t.Fatal("distinct credential operations shared a command fingerprint")
			}
			for i := range binding.Targets {
				if binding.Targets[i].Keys[0] == previous.Targets[i].Keys[0] {
					t.Fatal("distinct credential operations shared a counter charge target")
				}
			}
		}
		bindings = append(bindings, binding)
		if operation != "identity.session.bearer-authorize" && operation != "identity.session.bearer-issue" {
			continue
		}
		for _, mutate := range []func(*Context, *Subject){
			func(c *Context, _ *Subject) { c.Tenant = "other-tenant" },
			func(c *Context, _ *Subject) { c.Attempt = "other-command" },
			func(c *Context, _ *Subject) { c.Operation = "identity.session.transfer-generate" },
			func(_ *Context, s *Subject) { s.Actor = "other-actor" },
			func(_ *Context, s *Subject) { s.Resource = "another-source-session" },
			func(_ *Context, s *Subject) { s.Network = "2001:db8::2" },
		} {
			changedScope, changedSubject := scope, subject
			mutate(&changedScope, &changedSubject)
			if counters.Validate(command, changedScope, changedSubject, scope.Now) == nil {
				t.Fatal("bearer counter command accepted a changed original binding")
			}
		}
		if counters.Validate(command, scope, subject, scope.Now.Add(15*time.Minute)) == nil {
			t.Fatal("stale bearer counter command renewed its original evidence interval")
		}
	}
}

func TestSessionBearerAliasesAndClosedDefaultsDenyBeforeSignalAccess(t *testing.T) {
	cfg := evaluatorConfig(t)
	for i := range cfg.Sources {
		cfg.Sources[i].Read = func(context.Context, Context) (Signal, error) {
			t.Fatal("unadmitted operation accessed a risk signal")
			return Signal{}, nil
		}
	}
	evaluator, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []Action{"identity.session.bearer-authorize ", "identity.session.Bearer-authorize", "identity.session.bearer-issue.extra", "identity.session.bearer", "privileged"} {
		scope := testContext()
		scope.Operation = operation
		if _, err := evaluator.Evaluate(context.Background(), EvaluateRequest{Context: scope, Phase: NonIssuing}); !errors.Is(err, ErrInvalidAction) {
			t.Fatal("bearer alias entered the closed operation catalog", operation, err)
		}
	}
	scope := testContext()
	scope.Operation = "identity.session.refresh"
	result, err := evaluator.Evaluate(context.Background(), EvaluateRequest{Context: scope, Phase: NonIssuing})
	if err != nil || result.Decision.Action != Deny {
		t.Fatal("adjacent unclassified session operation lost its closed denial", err)
	}
}
