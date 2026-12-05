package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeAuthoritiesRequireExactTargetAndStage(t *testing.T) {
	ctx := t.Context()
	if _, err := (UserAnonymizeAuthorityWork{}).TargetFor("identity/mfa"); err == nil {
		t.Fatal("zero work revealed target scope")
	}
	spec := anonymizationProofIntent()
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	call := func(callback func(context.Context, UserAnonymizeAuthorityWork) error) (Work, error) {
		w := Work{state: &workState{ctx: ctx, binding: spec.Binding}}
		err := advanceUserAnonymizeLeaf(ctx, w, spec, "identity/mfa", callback)
		return w, err
	}
	var escaped UserAnonymizeAuthorityWork
	w, err := call(func(_ context.Context, h UserAnonymizeAuthorityWork) error {
		escaped = h
		got, err := h.TargetFor("identity/mfa")
		if err != nil || got != spec {
			t.Fatal("active MFA received different scope", err)
		}
		return nil
	})
	if err != nil || w.state.failed != nil {
		t.Fatal("matching owner did not perform its scope check", err)
	}
	if _, err := escaped.TargetFor("identity/mfa"); err == nil {
		t.Fatal("retained adapter handle stayed active")
	}
	for _, callback := range []func(context.Context, UserAnonymizeAuthorityWork) error{
		func(context.Context, UserAnonymizeAuthorityWork) error { return nil },
		func(_ context.Context, h UserAnonymizeAuthorityWork) error { _, _ = h.TargetFor("passkey"); return nil },
		func(ctx context.Context, h UserAnonymizeAuthorityWork) error {
			_, _ = h.Exec(ctx, "SELECT 1")
			return nil
		},
		func(ctx context.Context, h UserAnonymizeAuthorityWork) error {
			if _, err := h.TargetFor("identity/mfa"); err != nil {
				return err
			}
			// Simulate an existing cursor to hit the pre-SQL guard. A leaf
			// cannot hide the nested-query error by closing the first cursor.
			h.state.work.state.rows = &WorkRows{}
			_, _ = h.Query(ctx, "SELECT 1")
			h.state.work.state.rows = nil
			return nil
		},
	} {
		w, err := call(callback)
		if err == nil || w.state.failed == nil {
			t.Fatal("wrong stage or ignored error failed to poison owning work")
		}
	}
	q, err := prepareUserAnonymizeClaim(command, [32]byte{3}, [32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	plan := userAnonymizeLifecyclePlan(spec)
	work := Work{state: &workState{ctx: ctx, binding: spec.Binding, generation: 1,
		lifecycle: &workLifecycle{plan: plan}, execution: &domainExecution{reservation: &reservationState{request: q}}}}
	if err := advanceUserAnonymizeAuthorities(ctx, work, 1, nil, nil); err == nil || work.state.failed == nil || work.state.sqlStarted {
		t.Fatal("missing proof or native owners reached a database effect")
	}
}
