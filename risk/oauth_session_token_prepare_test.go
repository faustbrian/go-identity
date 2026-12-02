package risk

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestOAuthSessionTokenPreparationHasSeparatePrivilegedAdmission(t *testing.T) {
	policy := testPolicy(t)
	scope := testContext()
	scope.Operation = "identity.oauth-server.session-token-prepare"
	admission, err := policy.Admit(scope.Operation)
	if err != nil || admission.Operation != scope.Operation || admission.Preflight != "" || admission.Profile.Class != Privileged || admission.Profile.Phase != ReserveWithCommand {
		t.Fatal("session-token proof preparation lacks its own privileged admission", err)
	}
	for _, signals := range [][]Signal{nil, {testSignal(scope, "status", SignalClean)}, {testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalUnavailable)}} {
		assessment, err := policy.Assess(context.Background(), scope, signals)
		if err != nil || assessment.Decision.Action != Deny {
			t.Fatal("missing or unavailable proof preparation signals bypassed denial", err)
		}
	}
	assessment, err := policy.Assess(context.Background(), scope, []Signal{testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalClean)})
	if err != nil || assessment.Decision.Action != Allow {
		t.Fatal("verified proof preparation signals cannot reach protected reservation", err)
	}

	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{Actor: "actor", Resource: "oauth-client", Network: "192.0.2.1"}
	preparation, err := counters.Prepare(scope, subject, scope.Now)
	if err != nil {
		t.Fatal("session-token proof preparation cannot reserve privileged counters", err)
	}
	binding := preparation.Bindings()
	want := []Dimension{TenantDimension, ActorDimension, ResourceDimension, NetworkDimension}
	if binding.Operation != scope.Operation || binding.Phase != ReserveWithCommand || len(binding.Targets) != len(want) || counters.Validate(preparation, scope, subject, scope.Now) != nil {
		t.Fatal("proof preparation lost its own protected counter scope")
	}
	for i, dimension := range want {
		if binding.Targets[i].Dimension != dimension {
			t.Fatalf("counter target %d uses %q; want %q", i, binding.Targets[i].Dimension, dimension)
		}
	}
	exchangeScope := scope
	exchangeScope.Operation = "identity.oauth-server.session-token"
	exchange, err := counters.Prepare(exchangeScope, subject, scope.Now)
	if err != nil {
		t.Fatal("existing session-token exchange lost its privileged counter profile", err)
	}
	if counters.Validate(preparation, exchangeScope, subject, scope.Now) == nil || counters.Validate(exchange, scope, subject, scope.Now) == nil || binding.Fingerprint == exchange.Bindings().Fingerprint {
		t.Fatal("proof preparation and session-token exchange shared counter custody")
	}
	for _, action := range []Action{"identity.oauth-server.session-token-prepare ", "identity.oauth-server.Session-token-prepare", "identity.oauth-server.session-token-prepare.extra", "identity.oauth-server.session-token-preparation"} {
		if _, err := policy.Admit(action); !errors.Is(err, ErrInvalidAction) {
			t.Fatal("proof preparation alias entered the closed operation catalog", action, err)
		}
		unknown := scope
		unknown.Operation = action
		if _, err := counters.Prepare(unknown, subject, scope.Now); err == nil {
			t.Fatal("proof preparation alias acquired protected counter custody", action)
		}
	}
}
