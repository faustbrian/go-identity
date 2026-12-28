package risk

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// Security-key step-up options and verify are each protected credential
// mutations with the original tenant/user/session/network counters; aliases
// and the login assertion options keep their own classification.
func TestSecurityKeyStepUpRequiresProtectedCredentialMutation(t *testing.T) {
	policy := testPolicy(t)
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []Action{"identity.mfa.security-key-step-up-options", "identity.mfa.security-key-step-up-verify"} {
		scope := testContext()
		scope.Operation = operation
		admission, err := policy.Admit(operation)
		if err != nil || admission.Preflight != "" || admission.Profile.Class != CredentialMutation || admission.Profile.Phase != ReserveWithCommand {
			t.Fatal("step-up lacks exact protected mutation policy", operation, err)
		}
		assessment, err := policy.Assess(context.Background(), scope, []Signal{testSignal(scope, "status", SignalClean)})
		if err != nil || assessment.Decision.Action != Deny {
			t.Fatal("incomplete step-up signals bypassed denial", operation, err)
		}
		subject := Subject{User: "user", Session: "original-session", Network: "192.0.2.1"}
		command, err := counters.Prepare(scope, subject, scope.Now)
		if err != nil {
			t.Fatal("exact step-up counters unavailable", operation, err)
		}
		binding := command.Bindings()
		if binding.Phase != ReserveWithCommand || binding.Limit != 5 || binding.Window != 15*time.Minute || len(binding.Targets) != 4 || counters.Validate(command, scope, subject, scope.Now) != nil {
			t.Fatal("step-up weakened protected limits/original scope", operation)
		}
		other := subject
		other.Session = "other"
		if counters.Validate(command, scope, other, scope.Now) == nil {
			t.Fatal("foreign step-up session accepted", operation)
		}
	}
	for _, action := range []Action{"identity.mfa.security-key-step-up-options ", "identity.mfa.Security-key-step-up-verify", "identity.mfa.security-key-step-up"} {
		scope := testContext()
		scope.Operation = action
		if _, err := counters.Prepare(scope, Subject{User: "user", Session: "s", Network: "192.0.2.1"}, scope.Now); err == nil {
			t.Fatal("unselected alias acquired step-up counters", action)
		}
	}
	if admission, err := policy.Admit("identity.mfa.security-key-assert-options"); err == nil && admission.Profile.Class == CredentialMutation {
		t.Fatal("login assertion options were reclassified")
	}
}
