package risk

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestSSODomainChallengeRequiresExactOptIn(t *testing.T) {
	original := testPolicy(t)
	selected, err := original.WithSSODomainChallenge()
	if err != nil {
		t.Fatal(err)
	}
	scope := testContext()
	scope.Operation = "identity.sso.domain-challenge"
	subject := Subject{Actor: "organization-admin", Resource: "organization", Network: "192.0.2.1"}
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: selected, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := selected.Admit(scope.Operation)
	if err != nil || admission.Preflight != "" || admission.Profile.Class != Privileged || admission.Profile.Phase != ReserveWithCommand {
		t.Fatalf("selected challenge cannot reach protected reservation: %+v (%v)", admission, err)
	}
	for _, signals := range [][]Signal{nil, {testSignal(scope, "status", SignalClean)}, {testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalUnavailable)}} {
		assessment, err := selected.Assess(context.Background(), scope, signals)
		if err != nil || assessment.Decision.Action != Deny {
			t.Fatal("challenge bypassed current required signals", err)
		}
	}
	clean := []Signal{testSignal(scope, "status", SignalClean), testSignal(scope, "captcha", SignalClean)}
	if assessment, err := selected.Assess(context.Background(), scope, clean); err != nil || assessment.Decision.Action != Allow {
		t.Fatal("clean challenge denied protected preparation", err)
	}
	hinted := append([]Signal(nil), clean...)
	hinted[0].Trust = RequestHint
	if assessment, err := selected.Assess(context.Background(), scope, hinted); err != nil || assessment.Decision.Action != Deny {
		t.Fatal("request hint substituted for current trusted admission", err)
	}
	for _, change := range []func(*Signal){
		func(s *Signal) { s.Operation = "identity.organization.domain.evidence.apply" },
		func(s *Signal) { s.Tenant = "foreign-tenant" },
		func(s *Signal) { s.Attempt = "other-attempt" },
		func(s *Signal) { s.ExpiresAt = scope.Now },
	} {
		changed := append([]Signal(nil), clean...)
		change(&changed[0])
		if _, err := selected.Assess(context.Background(), scope, changed); !errors.Is(err, ErrInvalidSignal) {
			t.Fatal("challenge accepted foreign or expired current signal", err)
		}
	}
	command, err := counters.Prepare(scope, subject, scope.Now)
	if err != nil || command.Bindings().Phase != ReserveWithCommand || len(command.Bindings().Targets) != 4 || counters.Validate(command, scope, subject, scope.Now) != nil {
		t.Fatal("challenge missing original protected counters", err)
	}
	for _, missing := range []Subject{
		{Resource: subject.Resource, Network: subject.Network},
		{Actor: subject.Actor, Network: subject.Network},
		{Actor: subject.Actor, Resource: subject.Resource},
	} {
		if _, err := counters.Prepare(scope, missing, scope.Now); err == nil {
			t.Fatal("challenge prepared without trusted actor, organization or network")
		}
	}
	for _, change := range []func(*Context, *Subject){
		func(c *Context, _ *Subject) { c.Tenant = "foreign-tenant" },
		func(c *Context, _ *Subject) { c.Attempt = "other-attempt" },
		func(c *Context, _ *Subject) { c.Operation = "identity.organization.domain.evidence.apply" },
		func(c *Context, _ *Subject) { c.Operation = "identity.sso.domain-verify" },
		func(_ *Context, s *Subject) { s.Actor = "other-admin" },
		func(_ *Context, s *Subject) { s.Resource = "other-organization" },
		func(_ *Context, s *Subject) { s.Network = "192.0.2.2" },
	} {
		changed, target := scope, subject
		change(&changed, &target)
		if counters.Validate(command, changed, target, scope.Now) == nil {
			t.Fatal("challenge transferred original counter custody")
		}
	}
	deadline := scope.Now.Add(admission.Profile.EvidenceTTL)
	if counters.Validate(command, scope, subject, deadline.Add(-time.Microsecond)) != nil || counters.Validate(command, scope, subject, deadline) == nil {
		t.Fatal("challenge changed original exclusive expiry")
	}
	foreign, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: selected, Keys: []CounterDigestKey{key}})
	if err != nil || foreign.Validate(command, scope, subject, scope.Now) == nil {
		t.Fatal("challenge command transferred policy ownership", err)
	}
	unselected, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: original, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	if a, err := original.Admit(scope.Operation); err != nil || a.Preflight != Deny {
		t.Fatal("selection mutated original default deny", err)
	}
	if _, err := unselected.Prepare(scope, subject, scope.Now); err == nil {
		t.Fatal("unconfigured challenge acquired counters")
	}
	for operation := range canonicalOperations {
		if operation == scope.Operation {
			continue
		}
		before, beforeErr := original.Admit(operation)
		after, afterErr := selected.Admit(operation)
		if beforeErr != nil || afterErr != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("challenge selection changed another operation", operation)
		}
	}
	for _, action := range []Action{"identity.sso.domain-verify", "identity.sso.Domain-challenge", "identity.sso.domain-challenge ", "identity.sso.domain-challenge.extra"} {
		changed := scope
		changed.Operation = action
		if _, err := counters.Prepare(changed, subject, scope.Now); err == nil {
			t.Fatal("unchanged sibling or alias acquired challenge counters", action)
		}
	}
	if _, err := (Policy{}).WithSSODomainChallenge(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("zero policy selected challenge", err)
	}
	selectedAgain, err := selected.WithSSODomainChallenge()
	if err != nil || selectedAgain.state != selected.state {
		t.Fatal("repeated immutable selection changed policy owner", err)
	}
}
