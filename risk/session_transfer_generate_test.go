package risk

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestSessionTransferGenerationUsesProtectedOperationCounters(t *testing.T) {
	policy := testPolicy(t)
	scope := testContext()
	scope.Operation = "identity.session.transfer-generate"
	admission, err := policy.Admit(scope.Operation)
	if err != nil || admission.Operation != scope.Operation || admission.Preflight != "" || admission.Profile.Class != Privileged || admission.Profile.Phase != ReserveWithCommand {
		t.Fatal("transfer generation did not select protected command admission", err)
	}
	if decision, err := policy.Assess(context.Background(), scope, nil); err != nil || decision.Decision.Action != Deny {
		t.Fatal("missing current risk signals allowed proof generation", err)
	}
	signals := []Signal{testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalClean)}
	if decision, err := policy.Assess(context.Background(), scope, signals); err != nil || decision.Decision.Action != Allow {
		t.Fatal("verified risk signals did not admit possible proof generation", err)
	}
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{Actor: "actor", Resource: "source-session", Network: "192.0.2.1"}
	prepared, err := counters.Prepare(scope, subject, scope.Now)
	if err != nil || counters.Validate(prepared, scope, subject, scope.Now) != nil {
		t.Fatal("counter preparation did not retain original transfer scope", err)
	}
	sibling := scope
	sibling.Operation = "identity.oauth-server.session-token-prepare"
	other, err := counters.Prepare(sibling, subject, scope.Now)
	if err != nil || counters.Validate(prepared, sibling, subject, scope.Now) == nil || prepared.Bindings().Fingerprint == other.Bindings().Fingerprint {
		t.Fatal("distinct proof issuers shared protected counters", err)
	}
	otherTarget := subject
	otherTarget.Resource = "another-session"
	if counters.Validate(prepared, scope, otherTarget, scope.Now) == nil {
		t.Fatal("original preparation accepted another source session")
	}
	if _, err := policy.Admit("identity.session.transfer-generate.extra"); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unknown transfer action entered the protected catalog", err)
	}
}

func TestSessionTransferRedemptionUsesSeparateProtectedCounters(t *testing.T) {
	policy := testPolicy(t)
	scope := testContext()
	scope.Operation = "identity.session.transfer-consume"
	selected, err := policy.Admit(scope.Operation)
	if err != nil || selected.Profile.Class != Privileged || selected.Profile.Phase != ReserveWithCommand {
		t.Fatal("redemption cannot reserve protected command counters", err)
	}
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{Actor: "actor", Resource: "target-flow", Network: "192.0.2.1"}
	prepared, err := counters.Prepare(scope, subject, scope.Now)
	if err != nil || counters.Validate(prepared, scope, subject, scope.Now) != nil {
		t.Fatal("redemption lost exact current counter scope", err)
	}
	generation := scope
	generation.Operation = "identity.session.transfer-generate"
	if counters.Validate(prepared, generation, subject, scope.Now) == nil {
		t.Fatal("redemption reused a source generation counter plan")
	}
	if _, err := policy.Admit(scope.Operation + ".extra"); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unknown redemption action entered the protected catalog", err)
	}
}
