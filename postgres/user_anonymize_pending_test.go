package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeCommitMatchesOnlyOriginalPendingEffect(t *testing.T) {
	spec := anonymizeCodecSpec()
	result := anonymizeCodecResult(spec)
	stored := *result.UserAnonymize
	state := &workState{binding: spec.Binding, userAnonymize: &stored}
	w := Work{state: state}
	if matchesDomainResult(w, result) {
		t.Fatal("pending effect alone cannot commit without original proof and authority changes")
	}
	state.anonymizePasswordConsumed = true
	if matchesDomainResult(w, result) {
		t.Fatal("pending effect cannot commit without all target authority changes")
	}
	state.anonymizeAuthDone = true
	if !matchesDomainResult(w, result) {
		t.Fatal("native commit rejected its original pending receipt after all required effects")
	}
	changed := anonymizeCodecResult(spec)
	changed.UserAnonymize.LegalHold = !stored.LegalHold
	if matchesDomainResult(w, changed) {
		t.Fatal("native commit allowed a replacement pending receipt")
	}
}

func TestUserAnonymizePendingCannotStageUnownedEffect(t *testing.T) {
	ctx := context.Background()
	command, err := identity.NewUserAnonymizeCommand(anonymizationProofIntent())
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.UserAnonymize()
	plan := userAnonymizeLifecyclePlan(spec)
	if err := validateLifecyclePlan(spec.Binding, &plan); err != nil {
		t.Fatal("original typed command does not allow its requested event", err)
	}
	if err := validateLifecyclePlan(spec.Binding, nil); err == nil {
		t.Fatal("admission could omit its required event")
	}
	swapped := plan
	swapped.EventType = "identity.anonymized.v1"
	if err := validateLifecyclePlan(spec.Binding, &swapped); err == nil {
		t.Fatal("pending admission accepted a terminal event")
	}
	w := Work{state: &workState{ctx: ctx, binding: spec.Binding, generation: 1, lifecycle: &workLifecycle{plan: plan}}}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if err := w.StageLifecycle(0, now); err == nil || w.state.failed == nil || w.state.lifecycle.record != nil {
		t.Fatal("event staged without a native pending effect", err)
	}
	if pending, err := admitUserAnonymizePending(ctx, Work{}, "", time.Hour); err == nil || pending != (identity.UserAnonymizeReceipt{}) {
		t.Fatal("invalid Work returned a pending receipt")
	}
	// The public entry must reject the action before it needs a configured
	// repository or a caller-owned plan, also when binding/command disagree.
	for _, req := range []struct {
		binding identity.CommandBinding
		command identity.Command
	}{{spec.Binding, command}, {identity.CommandBinding{}, command}, {spec.Binding, identity.Command{}}} {
		r, result, err := (*Coordinator)(nil).ReserveCommand(ctx, req.binding, req.command, CommandPlan{Lifecycle: &plan})
		if err != invalidPlan() || r.state != nil || result != (identity.CommandResult{}) {
			t.Fatal("ordinary reservation recognized unselected anonymization", err)
		}
	}
}
