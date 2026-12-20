package risk

import (
	"bytes"
	"testing"
	"time"
)

func TestRequiredPasswordChangeCountersKeepRealCapabilityAndDefaultSessionDistinct(t *testing.T) {
	key, _ := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	policy, _ := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: testPolicy(t), Keys: []CounterDigestKey{key}})
	now := testContext().Now.UTC().Truncate(time.Microsecond)
	scope := Context{Tenant: "tenant", Operation: "identity.password.change", Attempt: "attempt"}
	subject := Subject{User: "user", Network: "127.0.0.1"}
	command, err := policy.PrepareRequiredPasswordChange(scope, subject, "original-change-grant", now)
	if err != nil || policy.ValidateRequiredPasswordChange(command, scope, subject, "original-change-grant", now) != nil {
		t.Fatal("selected capability counters rejected", err)
	}
	ordinary := subject
	ordinary.Session = "real-existing-session"
	baseline, err := policy.Prepare(scope, ordinary, now)
	if err != nil {
		t.Fatal(err)
	}
	selected, defaultBinding := command.Bindings(), baseline.Bindings()
	if selected.Window != defaultBinding.Window || selected.Limit != defaultBinding.Limit || selected.Phase != ReserveWithCommand || len(selected.Targets) != 4 || selected.Targets[2].Dimension != CapabilityDimension || defaultBinding.Targets[2].Dimension != SessionDimension {
		t.Fatal("required change altered ordinary credential-mutation limits or fabricated a session")
	}
	if _, err := policy.Prepare(scope, subject, now); err == nil {
		t.Fatal("default session policy widened")
	}
	if policy.Validate(command, scope, subject, now) == nil {
		t.Fatal("capability profile became ordinary session allowance")
	}
	for _, edit := range []func(*Context, *Subject, *string){
		func(c *Context, _ *Subject, _ *string) { c.Tenant = "foreign" },
		func(c *Context, _ *Subject, _ *string) { c.Attempt = "foreign" },
		func(_ *Context, s *Subject, _ *string) { s.User = "foreign" },
		func(_ *Context, s *Subject, _ *string) { s.Network = "192.0.2.1" },
		func(_ *Context, _ *Subject, id *string) { *id = "other-grant" },
	} {
		c, s, id := scope, subject, "original-change-grant"
		edit(&c, &s, &id)
		if policy.ValidateRequiredPasswordChange(command, c, s, id, now) == nil {
			t.Fatal("foreign original capability/counter scope admitted")
		}
	}
	if policy.ValidateRequiredPasswordChange(command, scope, subject, "original-change-grant", now.Add(selected.Window)) == nil {
		t.Fatal("stale counter evidence renewed")
	}
}
