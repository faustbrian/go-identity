package risk

import (
	"bytes"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestMFACompletionCountersRetainProtectedPolicyWithoutSession(t *testing.T) {
	testMFACompletionCounters(t, "identity.mfa.totp-verify")
}

func TestRecoveryCompletionCountersRetainProtectedPolicyWithoutSession(t *testing.T) {
	testMFACompletionCounters(t, "identity.mfa.recovery-use")
}

func TestOTPCompletionCountersRetainProtectedPolicyWithoutSession(t *testing.T) {
	testMFACompletionCounters(t, "identity.mfa.otp-verify")
}

func TestTrustedDeviceCompletionCountersRetainProtectedPolicyWithoutSession(t *testing.T) {
	testMFACompletionCounters(t, "identity.mfa.trusted-device-use")
}

func TestTrustedDeviceCompletionCountersCannotBorrowAnotherAttemptOrAction(t *testing.T) {
	key, err := NewCounterDigestKey(1, bytes.Repeat([]byte{71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config := CommandCounterPolicyConfig{Policy: testPolicy(t), Keys: []CounterDigestKey{key}}
	policy, err := NewCommandCounterPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	now := testContext().Now.UTC().Truncate(time.Microsecond)
	scope := Context{Tenant: "tenant", Operation: "identity.mfa.trusted-device-use", Attempt: "attempt"}
	subject := Subject{User: "original-subject", Network: "192.0.2.1"}
	command, err := policy.PrepareMFACompletion(scope, subject, "original-child", now)
	if err != nil {
		t.Fatal("trusted-device original continuation cannot reserve protected counters", err)
	}
	for _, change := range []struct {
		name   string
		mutate func(*Context, *Subject)
	}{
		{"tenant", func(c *Context, _ *Subject) { c.Tenant = "foreign-tenant" }},
		{"attempt", func(c *Context, _ *Subject) { c.Attempt = "foreign-attempt" }},
		{"subject", func(_ *Context, s *Subject) { s.User = "foreign-user" }},
		{"network", func(_ *Context, s *Subject) { s.Network = "192.0.2.2" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			foreignScope, foreignSubject := scope, subject
			change.mutate(&foreignScope, &foreignSubject)
			if policy.ValidateMFACompletion(command, foreignScope, foreignSubject, "original-child", now) == nil {
				t.Fatal("trusted-device counter intent transferred scope")
			}
		})
	}
	for _, action := range []Action{"identity.mfa.totp-verify", "identity.mfa.otp-verify", "identity.mfa.recovery-use"} {
		other := scope
		other.Operation = action
		otherCommand, err := policy.PrepareMFACompletion(other, subject, "original-child", now)
		if err != nil {
			t.Fatal("existing MFA completion unavailable", action, err)
		}
		if policy.ValidateMFACompletion(otherCommand, scope, subject, "original-child", now) == nil || policy.ValidateMFACompletion(command, other, subject, "original-child", now) == nil {
			t.Fatal("another MFA action substituted for trusted-device intent", action)
		}
	}
	for _, action := range []Action{"identity.mfa.trusted-device-revoke", "identity.mfa.trusted-device-verify", "trusted-device-use", "identity.mfa.Trusted-device-use", "identity.mfa.trusted-device-use ", "identity.mfa.trusted-device-use-all"} {
		other := scope
		other.Operation = action
		if _, err := policy.PrepareMFACompletion(other, subject, "original-child", now); err == nil {
			t.Fatal("non-completion action acquired anonymous device counters", action)
		}
		if policy.ValidateMFACompletion(command, other, subject, "original-child", now) == nil {
			t.Fatal("non-completion action adopted device intent", action)
		}
	}
	foreignPolicy, err := NewCommandCounterPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	if foreignPolicy.ValidateMFACompletion(command, scope, subject, "original-child", now) == nil || policy.ValidateMFACompletion(CounterCommand{}, scope, subject, "original-child", now) == nil || policy.ValidateMFACompletion(command, scope, subject, "original-child", now.Add(-identity.MaximumStampLead-time.Microsecond)) == nil {
		t.Fatal("foreign policy, absent intent or earlier primary time adopted original intent")
	}
}

func testMFACompletionCounters(t *testing.T, action Action) {
	t.Helper()
	key, _ := NewCounterDigestKey(1, bytes.Repeat([]byte{71}, 32))
	policy, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: testPolicy(t), Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	now := testContext().Now.UTC().Truncate(time.Microsecond)
	scope := Context{Tenant: "tenant", Operation: action, Attempt: "attempt"}
	subject := Subject{User: "original-subject", Network: "127.0.0.1"}
	command, err := policy.PrepareMFACompletion(scope, subject, "original-child", now)
	if err != nil {
		t.Fatal("anonymous MFA counter unavailable", err)
	}
	b := command.Bindings()
	if b.Limit != 5 || b.Window != 15*time.Minute || b.Phase != ReserveWithCommand || len(b.Targets) != 4 || b.Targets[2].Dimension != CapabilityDimension {
		t.Fatal("MFA weakened protected limits")
	}
	if policy.ValidateMFACompletion(command, scope, subject, "original-child", now) != nil {
		t.Fatal("original MFA intent rejected")
	}
	if policy.ValidateVerification(command, scope, subject, "original-child", now) == nil || policy.Validate(command, scope, subject, now) == nil {
		t.Fatal("MFA crossed another counter lane")
	}
	changed := scope
	changed.Operation = "identity.mfa.enable"
	if _, err := policy.PrepareMFACompletion(changed, subject, "original-child", now); err == nil {
		t.Fatal("MFA enrollment silently became sessionless")
	}
	if policy.ValidateMFACompletion(command, scope, subject, "other-child", now) == nil || policy.ValidateMFACompletion(command, scope, subject, "original-child", now.Add(15*time.Minute)) == nil {
		t.Fatal("changed or expired child adopted intent")
	}
	subject.Session = "invented-session"
	if _, err := policy.PrepareMFACompletion(scope, subject, "original-child", now); err == nil {
		t.Fatal("fabricated session admitted")
	}
}
