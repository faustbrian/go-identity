package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizePasswordWorkClosesBorrowAndRequiresOriginalFences(t *testing.T) {
	ctx := t.Context()
	command, err := identity.NewUserAnonymizeCommand(anonymizationProofIntent())
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.UserAnonymize()
	proof := [32]byte{31}
	claimed, err := prepareUserAnonymizeClaim(command, proof, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	fixture := func(q claimRequest) Work {
		plan := userAnonymizeLifecyclePlan(spec)
		registry := &ContributorRegistry{state: &contributorRegistryState{}}
		coordinator := &Coordinator{registry: registry}
		reservation := &reservationState{request: q, coordinator: coordinator, journal: journalReservation{generation: 1}}
		return Work{state: &workState{ctx: ctx, binding: spec.Binding, generation: 1, registry: registry.state,
			lifecycle: &workLifecycle{plan: plan}, execution: &domainExecution{coordinator: coordinator, reservation: reservation}}}
	}
	var escaped UserAnonymizePasswordWork
	w := fixture(claimed)
	err = consumeUserAnonymizePassword(ctx, w, func(_ context.Context, h UserAnonymizePasswordWork) error {
		escaped = h
		got, digest, err := h.Intent()
		if err != nil || got != spec || digest != proof {
			t.Fatal("original invocation did not bind the exact typed request and proof", err)
		}
		return nil // a success assertion alone cannot stand in for primary fences
	})
	if err == nil || w.state.failed == nil || w.state.anonymizePasswordConsumed {
		t.Fatal("missing current authority did not abort work")
	}
	if _, _, err := escaped.Intent(); err == nil {
		t.Fatal("expired borrowed invocation exposed original custody")
	}
	if _, err := escaped.Exec(ctx, "SELECT 1"); err == nil {
		t.Fatal("expired borrowed invocation accepted SQL")
	}
	for _, candidate := range []claimRequest{{source: &command}, {}} {
		w := fixture(candidate)
		if err := consumeUserAnonymizePassword(ctx, w, func(context.Context, UserAnonymizePasswordWork) error {
			t.Fatal("claim without original password custody reached password owner")
			return nil
		}); err == nil || w.state.failed == nil {
			t.Fatal("unprepared claim was not rejected")
		}
	}
	w = fixture(claimed)
	w.state.generation++
	if err := consumeUserAnonymizePassword(ctx, w, func(context.Context, UserAnonymizePasswordWork) error {
		t.Fatal("foreign generation reached password owner")
		return nil
	}); err == nil {
		t.Fatal("foreign generation obtained native Work")
	}
	w = fixture(claimed)
	if err := consumeUserAnonymizePassword(ctx, w, func(context.Context, UserAnonymizePasswordWork) error { return identity.ForbiddenError{} }); !errors.As(err, new(identity.ForbiddenError)) || w.state.failed == nil || w.state.anonymizePasswordConsumed {
		t.Fatal("original owner denial did not poison the owning transaction", err)
	}
}
