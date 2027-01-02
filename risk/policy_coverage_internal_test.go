package risk

import (
	"context"
	"errors"
	"testing"
)

// Selecting an OAuth mode a policy already has returns that same policy, and
// the zero policy selects nothing.
func TestPolicyReselectingOAuthModesReturnsTheSamePolicy(t *testing.T) {
	p, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	forward, err := p.WithOAuthProxyForward()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := forward.WithOAuthProxyForward(); err != nil || again.state != forward.state {
		t.Fatal("reselecting proxy forward built another policy", err)
	}
	reauthentication, err := p.WithOAuthReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := reauthentication.WithOAuthReauthentication(); err != nil || again.state != reauthentication.state {
		t.Fatal("reselecting reauthentication built another policy", err)
	}
	if _, err := (Policy{}).WithOAuthReauthentication(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("the zero policy selected reauthentication", err)
	}
}

// Anonymous CAPTCHA selection admits only the named authentication actions.
func TestPolicyAnonymousCaptchaSelectionRefusesOtherActions(t *testing.T) {
	p, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []Action{"identity.profile.get", "identity.magic-link.consume"} {
		if _, err := p.withAnonymousCaptcha(action); !errors.Is(err, ErrInvalidPolicy) {
			t.Error("CAPTCHA selected for", action, err)
		}
	}
}

// Assessment refuses a context without a tenant, a positive signal outside
// the password signal, and an unknown decision ranks below every action.
func TestPolicyAssessmentRefusesContextAndPositiveSignal(t *testing.T) {
	p, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	c := testContext()
	c.Tenant = ""
	if got, err := p.Assess(context.Background(), c, nil); got.Decision != (Decision{}) || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("a context without a tenant was assessed", err)
	}
	c = testContext()
	a, err := p.Admit(c.Operation)
	if err != nil {
		t.Fatal(err)
	}
	positive := testSignal(c, "status", SignalPositive)
	if validSignal(positive, c, a.Profile, p.state.limits, 0) {
		t.Fatal("a positive non-password signal was valid")
	}
	if rank(DecisionAction("unknown")) != 0 || rank(Allow) == 0 {
		t.Fatal("an unknown decision ranked as an action")
	}
}
