package risk

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestTightenAuthenticationLimitSelectsActualImmediateSuccessor(t *testing.T) {
	current := testPolicy(t)
	original := current.Binding()
	next, err := current.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	if next.Binding().Version() != original.Version()+1 || next.Binding().Digest() == original.Digest() || current.Binding() != original {
		t.Fatal("actual successor or immutable predecessor lost")
	}
	before, _ := current.Admit("identity.password.signin")
	after, _ := next.Admit("identity.password.signin")
	if before.Profile.Limit != 10 || after.Profile.Limit != 9 {
		t.Fatal("authentication limit did not change")
	}
	after.Profile.Limit = before.Profile.Limit
	if !reflect.DeepEqual(before.Profile, after.Profile) {
		t.Fatal("unrelated authentication settings changed")
	}
	for action := range canonicalOperations {
		before, err := current.Admit(action)
		if err != nil {
			t.Fatal(err)
		}
		after, err := next.Admit(action)
		if before.Profile.Class == Authentication {
			after.Profile.Limit = before.Profile.Limit
		}
		if err != nil || after.PolicyVersion != before.PolicyVersion+1 || after.Preflight != before.Preflight || !reflect.DeepEqual(before.Profile, after.Profile) {
			t.Fatal("another action profile changed", action, err)
		}
	}
	// Restore only the two selected state fields: the complete binding must
	// equal the original, including every optional admission arm and signal order.
	state := *next.state
	state.version = current.state.version
	state.profiles = make(map[ProfileClass]Profile, len(next.state.profiles))
	for class, profile := range next.state.profiles {
		state.profiles[class] = profile
	}
	state.profiles[Authentication] = current.state.profiles[Authentication]
	if (Policy{state: &state}).Binding() != original {
		t.Fatal("successor changed another core setting")
	}
}

func TestTightenAuthenticationLimitUsesSameCounterKeysAndOriginalWindow(t *testing.T) {
	current := testPolicy(t)
	next, err := current.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	fixture := testCounterCoordinator(t, counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
		return NewCounterResult(command, CounterCommitted, snapshotFor(command, 10))
	}))
	makeCoordinator := func(policy Policy) CounterCoordinator {
		c, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: policy, Store: fixture.state.store, Clock: fixture.state.clock, Timeout: time.Second, Keys: fixture.state.keys})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	beforeOwner, afterOwner := makeCoordinator(current), makeCoordinator(next)
	before, err := beforeOwner.Prepare(testContext(), counterSubject(), BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	after, err := afterOwner.Prepare(testContext(), counterSubject(), BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	a, b := before.Bindings(), after.Bindings()
	if a.Fingerprint == b.Fingerprint || a.PolicyVersion+1 != b.PolicyVersion || !a.PreparedAt.Equal(b.PreparedAt) || a.Window != b.Window {
		t.Fatal("successor did not bind new policy while retaining original window")
	}
	for i, target := range a.Targets {
		if target.Dimension != b.Targets[i].Dimension || !slices.Equal(target.Keys, b.Targets[i].Keys) {
			t.Fatal("policy revision reset existing keyed counter identity")
		}
	}
	oldResult, err := beforeOwner.Mutate(context.Background(), before)
	if err != nil {
		t.Fatal(err)
	}
	newResult, err := afterOwner.Mutate(context.Background(), after)
	if err != nil || oldResult.Signal.State != SignalClean || newResult.Signal.State != SignalThrottle {
		t.Fatal("new policy did not enforce tighter actual post-state", err)
	}
	if !oldResult.Signal.ObservedAt.Equal(newResult.Signal.ObservedAt) || !oldResult.Signal.ExpiresAt.Equal(newResult.Signal.ExpiresAt) {
		t.Fatal("policy successor refreshed observation validity")
	}
	if _, err := afterOwner.Mutate(context.Background(), before); !errors.Is(err, ErrInvalidCounterCommand) {
		t.Fatal("successor accepted predecessor command authority", err)
	}
}

func TestTightenAuthenticationLimitRejectsNonSuccessors(t *testing.T) {
	current := testPolicy(t)
	for _, limit := range []uint64{0, 10, 11, ^uint64(0)} {
		if next, err := current.TightenAuthenticationLimit(limit); !errors.Is(err, ErrInvalidPolicy) || next.Binding().Valid() {
			t.Fatal("invalid or non-tightening limit selected", limit, err)
		}
	}
	if next, err := (Policy{}).TightenAuthenticationLimit(1); !errors.Is(err, ErrInvalidPolicy) || next.Binding().Valid() {
		t.Fatal("zero policy produced authority", err)
	}
	config := testPolicyConfig()
	config.Version = ^uint64(0) - 1
	penultimate, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	final, err := penultimate.TightenAuthenticationLimit(9)
	if err != nil || final.Binding().Version() != ^uint64(0) {
		t.Fatal("last representable successor rejected", err)
	}
	config.Version = ^uint64(0)
	last, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	if next, err := last.TightenAuthenticationLimit(9); !errors.Is(err, ErrInvalidPolicy) || next.Binding().Valid() {
		t.Fatal("policy version overflow accepted", err)
	}
}
