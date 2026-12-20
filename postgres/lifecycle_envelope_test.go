package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestCanonicalCreationPlanRetainsDistinctOriginalEventIdentity(t *testing.T) {
	_, _, plan := coordinatorFixture(t)
	binding := codecBinding()
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive, LifecycleEventID: event})
	if err != nil {
		t.Fatal(err)
	}
	first, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive, LifecycleEventID: other})
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareClaim(changed, [32]byte{1})
	if err != nil || bytes.Equal(first.canonical, second.canonical) {
		t.Fatal("event identity absent from original command fingerprint", err)
	}
	plan.Lifecycle = &LifecyclePlan{EventType: "identity.created.v1", AfterVersion: 1, CanonicalEventID: event}
	wire, err := encodeKernelPlan(binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeKernelPlan(binding, [32]byte{1}, wire)
	if err != nil || restored.Lifecycle == nil || restored.Lifecycle.CanonicalEventID != event {
		t.Fatal("original prepared event identity was not recoverable", err)
	}
}

func TestCanonicalCreationDirectCoordinatorRejectsLegacyContributor(t *testing.T) {
	c, original, plan := coordinatorFixture(t)
	spec, _ := original.CreateUser()
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	spec.LifecycleEventID = event
	command, err := identity.NewUserCreationCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	plan.Lifecycle.CanonicalEventID = event
	if _, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil {
		t.Fatal("direct coordinator admitted canonical publication with legacy-only contributor")
	}
}
