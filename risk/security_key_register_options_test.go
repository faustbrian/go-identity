package risk

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestSecurityKeyRegisterOptionsRequireProtectedCredentialMutation(t *testing.T) {
	policy := testPolicy(t)
	scope := testContext()
	scope.Operation = "identity.mfa.security-key-register-options"
	admission, err := policy.Admit(scope.Operation)
	if err != nil || admission.Preflight != "" || admission.Profile.Class != CredentialMutation || admission.Profile.Phase != ReserveWithCommand {
		t.Fatal("security-key options lack exact protected mutation policy", err)
	}
	for _, signals := range [][]Signal{nil, {testSignal(scope, "status", SignalClean)}, {testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalUnavailable)}} {
		assessment, err := policy.Assess(context.Background(), scope, signals)
		if err != nil || assessment.Decision.Action != Deny {
			t.Fatal("incomplete/unavailable options signals bypassed denial", err)
		}
	}
	assessment, err := policy.Assess(context.Background(), scope, []Signal{testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalClean)})
	if err != nil || assessment.Decision.Action != Allow {
		t.Fatal("complete provider signals cannot reach protected reservation", err)
	}
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{User: "user", Session: "original-session", Network: "192.0.2.1"}
	command, err := counters.Prepare(scope, subject, scope.Now)
	if err != nil {
		t.Fatal("exact options counters unavailable", err)
	}
	binding := command.Bindings()
	if binding.Phase != ReserveWithCommand || binding.Limit != 5 || binding.Window != 15*time.Minute || len(binding.Targets) != 4 || counters.Validate(command, scope, subject, scope.Now) != nil {
		t.Fatal("options weakened protected limits/original scope")
	}
	for name, change := range map[string]func(*Context, *Subject){
		"tenant":        func(c *Context, _ *Subject) { c.Tenant = "other" },
		"command":       func(c *Context, _ *Subject) { c.Attempt = "other" },
		"user":          func(_ *Context, s *Subject) { s.User = "other" },
		"session":       func(_ *Context, s *Subject) { s.Session = "other" },
		"network":       func(_ *Context, s *Subject) { s.Network = "192.0.2.2" },
		"enable action": func(c *Context, _ *Subject) { c.Operation = "identity.mfa.enable" },
	} {
		t.Run(name, func(t *testing.T) {
			c, s := scope, subject
			change(&c, &s)
			if counters.Validate(command, c, s, scope.Now) == nil {
				t.Fatal("foreign options counter scope accepted")
			}
		})
	}
	for _, action := range []Action{"identity.mfa.security-key-register-options ", "identity.mfa.Security-key-register-options", "identity.mfa.security-key-register-options-all", "identity.mfa.security-key-assert-options"} {
		other := scope
		other.Operation = action
		if _, err := counters.Prepare(other, subject, scope.Now); err == nil {
			t.Fatal("unselected alias/operation acquired options counters", action)
		}
	}
	foreign, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	if foreign.Validate(command, scope, subject, scope.Now) == nil || counters.Validate(command, scope, subject, scope.Now.Add(15*time.Minute)) == nil {
		t.Fatal("foreign policy/expired options intent accepted")
	}
	if _, err := (Policy{}).Admit(scope.Operation); err == nil {
		t.Fatal("missing policy admitted options")
	}
}
