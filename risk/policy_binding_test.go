package risk

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"
)

func TestPolicyBindingIssuerUsesConcreteEvaluatorAndHighestRetainedKey(t *testing.T) {
	now := testContext().Now
	config := issuerConfig(t, &now, evidenceExecutor{resolve: missingEvidence})
	key, err := NewEvidenceKey(2, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config.Keys = append(config.Keys, key)
	issuer, err := NewPhoneEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if issuer.PolicyBinding() != config.Evaluation.state.policy.Binding() || issuer.EvidenceKeyVersion() != 2 {
		t.Fatal("issuer metadata detached from concrete evaluation/key custody")
	}
	config.Keys[1] = EvidenceKey{}
	if issuer.EvidenceKeyVersion() != 2 {
		t.Fatal("issuer retained caller key slice")
	}
	if (PhoneEvidenceIssuer{}).PolicyBinding().Valid() || (PhoneEvidenceIssuer{}).EvidenceKeyVersion() != 0 {
		t.Fatal("zero issuer acquired custody metadata")
	}
}

func TestPolicyBindingUsesActualImmutableDefinition(t *testing.T) {
	c := testPolicyConfig()
	policy, err := NewPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	binding := policy.Binding()
	if !binding.Valid() || binding.Version() != c.Version || binding.Digest() == ([32]byte{}) {
		t.Fatal("actual policy missing binding")
	}
	if (Policy{}).Binding().Valid() {
		t.Fatal("zero policy acquired a definition")
	}
	c.Profiles[0].RequiredSignals[0] = "mutated"
	if policy.Binding() != binding {
		t.Fatal("caller configuration changed immutable definition")
	}
	clone := testPolicyConfig()
	slices.Reverse(clone.Profiles)
	reordered, err := NewPolicy(clone)
	if err != nil || reordered.Binding() != binding {
		t.Fatal("equivalent policy ordering changed definition", err)
	}
	signalOrder := testPolicyConfig()
	slices.Reverse(signalOrder.Profiles[0].RequiredSignals)
	reorderedSignals, err := NewPolicy(signalOrder)
	if err != nil || reorderedSignals.Binding().Digest() == binding.Digest() {
		t.Fatal("evaluation signal order collapsed into the original definition", err)
	}
	next := testPolicyConfig()
	next.Version++
	next.Profiles[0].Limit--
	successor, err := NewPolicy(next)
	if err != nil || successor.Binding().Version() != next.Version || successor.Binding().Digest() == binding.Digest() {
		t.Fatal("actual successor settings were not bound", err)
	}
	versionOnly := testPolicyConfig()
	versionOnly.Version++
	revision, err := NewPolicy(versionOnly)
	if err != nil || revision.Binding().Digest() != binding.Digest() || revision.Binding().Version() == binding.Version() {
		t.Fatal("policy revision confused with settings identity", err)
	}
}

func TestPolicyBindingPreservesExecutableSignalOrder(t *testing.T) {
	var bindings []PolicyBinding
	for _, reverse := range []bool{false, true} {
		config := testPolicyConfig()
		if reverse {
			slices.Reverse(config.Profiles[0].RequiredSignals)
		}
		policy, err := NewPolicy(config)
		if err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, policy.Binding())
		evaluation := evaluatorConfig(t)
		evaluation.Policy = policy
		evaluation.Sources[0].Read = func(_ context.Context, c Context) (Signal, error) {
			return testSignal(c, "status", SignalDeny), nil
		}
		called := false
		evaluation.Sources[1].Expensive = true
		evaluation.Sources[1].Read = func(_ context.Context, c Context) (Signal, error) {
			called = true
			return testSignal(c, "captcha", SignalClean), nil
		}
		evaluator, err := NewEvaluator(evaluation)
		if err != nil {
			t.Fatal(err)
		}
		result, err := evaluator.Evaluate(context.Background(), EvaluateRequest{Context: testContext(), Phase: NonIssuing})
		if err != nil || result.Decision.Action != Deny || called != reverse {
			t.Fatal("ordered early denial changed actual reader behavior", err)
		}
	}
	if bindings[0] == bindings[1] {
		t.Fatal("different executable reader order shared native definition")
	}
}

func TestPolicyBindingCoversEveryCurrentDefinitionSelection(t *testing.T) {
	base := testPolicy(t)
	for name, edit := range map[string]func(*policyState){
		"limits":                 func(s *policyState) { s.limits.MaxLimit-- },
		"hibp ttl":               func(s *policyState) { s.hibpTTL = time.Minute },
		//glippy:ignore missing-enum-map-key -- a one-action selection is the edit under test.
		"hibp operations":        func(s *policyState) { s.hibpOperations = map[Action]bool{"identity.password.change": true} },
		"passkey discovery":      func(s *policyState) { s.passkeyDiscovery = true },
		"oauth discovery":        func(s *policyState) { s.oauthDiscovery = true },
		"sso discovery":          func(s *policyState) { s.ssoDiscovery = true },
		"sso domain":             func(s *policyState) { s.ssoDomainChallenge = true },
		"oauth proxy":            func(s *policyState) { s.oauthProxyForward = true },
		"oauth reauthentication": func(s *policyState) { s.oauthReauthentication = true },
		"password signup":        func(s *policyState) { s.passwordSignupCaptcha = true },
		"username signup":        func(s *policyState) { s.usernameSignupCaptcha = true },
		"password reset":         func(s *policyState) { s.passwordResetRequestCaptcha = true },
		"magic link":             func(s *policyState) { s.magicLinkRequestCaptcha = true },
		"anonymous signin":       func(s *policyState) { s.anonymousSigninCaptcha = true },
		"password signin":        func(s *policyState) { s.passwordSigninCaptcha = true },
		"phone signin":           func(s *policyState) { s.phonePasswordSigninCaptcha = true },
		"username signin":        func(s *policyState) { s.usernamePasswordSigninCaptcha = true },
		"passkey signin":         func(s *policyState) { s.passkeySigninCaptcha = true },
		"otp signin":             func(s *policyState) { s.otpSigninCaptcha = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := *base.state
			edit(&state)
			if (Policy{state: &state}).Binding().Digest() == base.Binding().Digest() {
				t.Fatal("definition change retained old settings identity")
			}
		})
	}
	ctx := testContext()
	signals := []Signal{testSignal(ctx, "status", SignalClean), testSignal(ctx, "captcha", SignalClean)}
	before, err := base.Assess(context.Background(), ctx, signals)
	if err != nil {
		t.Fatal(err)
	}
	_ = base.Binding()
	after, err := base.Assess(context.Background(), ctx, signals)
	if err != nil || before.PolicyVersion != after.PolicyVersion || before.Decision != after.Decision || !slices.Equal(before.Signals, after.Signals) {
		t.Fatal("binding changed actual assessment", err)
	}
}
