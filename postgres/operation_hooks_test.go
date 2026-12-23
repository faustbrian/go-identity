package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type recordingOperationHook struct {
	before   func(identity.BeforeHookInput) (identity.BeforeHookResult, error)
	observed []identity.AfterHookInput
}

func (h *recordingOperationHook) Before(_ context.Context, in identity.BeforeHookInput) (identity.BeforeHookResult, error) {
	return h.before(in)
}

func (h *recordingOperationHook) After(_ context.Context, in identity.AfterHookInput) error {
	h.observed = append(h.observed, in)
	return errors.New("observer failure is dropped")
}

func testOperationHooks(t *testing.T, h *recordingOperationHook) *operationHooks {
	t.Helper()
	runner, err := identity.NewHookRunner([]identity.Hook{h}, identity.HookRunnerConfig{MaximumDuration: time.Second, Reasons: []identity.PolicyReason{"blocked"}})
	if err != nil {
		t.Fatal(err)
	}
	hooks, err := newOperationHooks(runner, []string{"identity.otp.send"})
	if err != nil {
		t.Fatal(err)
	}
	return hooks
}

func TestOperationHooksRequireRunnerAndSelection(t *testing.T) {
	if hooks, err := newOperationHooks(nil, nil); err != nil || hooks != nil {
		t.Fatal("unselected hooks were not a no-op", err)
	}
	runner, err := identity.NewHookRunner([]identity.Hook{&recordingOperationHook{}}, identity.HookRunnerConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for name, ops := range map[string][]string{"no operations": nil, "duplicate": {"a", "a"}, "blank": {" "}} {
		if _, err := newOperationHooks(runner, ops); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, err := newOperationHooks(nil, []string{"identity.otp.send"}); err == nil {
		t.Fatal("operations without a runner accepted")
	}
	var none *operationHooks
	if err := none.before(t.Context(), RequestKeyScope{RouteID: "identity.otp.send"}, "AQEBAQEBAQEBAQEBAQEBAQ"); err != nil {
		t.Fatal("nil hooks ran before", err)
	}
	none.after(t.Context(), identity.CommandBinding{OperationID: "identity.otp.send", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}, identity.CommandResult{}, false)
}

func TestOperationHooksBeforeDecisions(t *testing.T) {
	scope := RequestKeyScope{RouteID: "identity.otp.send", TenantID: "tenant-a", ActorID: "actor-a"}
	command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	var seen identity.OperationContext
	h := &recordingOperationHook{before: func(in identity.BeforeHookInput) (identity.BeforeHookResult, error) {
		seen = in.Context
		return identity.BeforeHookResult{Decision: identity.BeforeHookContinue}, nil
	}}
	hooks := testOperationHooks(t, h)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := hooks.before(ctx, scope, command); err != nil {
		t.Fatal(err)
	}
	if seen.OperationID != scope.RouteID || seen.TenantID != "tenant-a" || seen.ActorID != "actor-a" || seen.CommandID != command || !seen.Deadline.Equal(deadline) {
		t.Fatal("before hook lost the operation context or deadline", seen)
	}
	other := scope
	other.RouteID = "identity.password.signup"
	seen = identity.OperationContext{}
	if err := hooks.before(ctx, other, command); err != nil || seen.OperationID != "" {
		t.Fatal("unselected operation ran before hooks", err)
	}
	h.before = func(identity.BeforeHookInput) (identity.BeforeHookResult, error) {
		return identity.BeforeHookResult{Decision: identity.BeforeHookReject, Reasons: []identity.PolicyReason{"blocked"}}, nil
	}
	var rejected identity.HookRejectedError
	if err := hooks.before(ctx, scope, command); !errors.As(err, &rejected) || len(rejected.Reasons) != 1 || rejected.Reasons[0] != "blocked" {
		t.Fatal("rejection lost its registered reason", err)
	}
	h.before = func(identity.BeforeHookInput) (identity.BeforeHookResult, error) {
		return identity.BeforeHookResult{}, errors.New("hook outage")
	}
	var unavailable identity.UnavailableError
	if err := hooks.before(ctx, scope, command); !errors.As(err, &unavailable) {
		t.Fatal("hook failure was not redacted as unavailable", err)
	}
}

func TestOperationHooksAfterMapsOutcomesAndReplay(t *testing.T) {
	h := &recordingOperationHook{}
	hooks := testOperationHooks(t, h)
	b := identity.CommandBinding{OperationID: "identity.otp.send", TenantID: "tenant-a", ActorID: "actor-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	for _, tc := range []struct {
		outcome  identity.CommitOutcome
		replayed bool
		want     identity.AttemptedCommitOutcome
	}{
		{identity.CommitOutcomeCommitted, false, identity.AttemptedCommitOutcomeCommitted},
		{identity.CommitOutcomeCommitted, true, identity.AttemptedCommitOutcomeCommitted},
		{identity.CommitOutcomeNotCommitted, false, identity.AttemptedCommitOutcomeNotCommitted},
		{identity.CommitOutcomeConflict, false, identity.AttemptedCommitOutcomeUnknown},
		{identity.CommitOutcomeUnknown, false, identity.AttemptedCommitOutcomeUnknown},
		{identity.CommitOutcomeInProgress, false, identity.AttemptedCommitOutcomeUnknown},
	} {
		before := len(h.observed)
		hooks.after(t.Context(), b, identity.CommandResult{Outcome: tc.outcome}, tc.replayed)
		if len(h.observed) != before+1 {
			t.Fatal("after hook did not run exactly once", tc.outcome)
		}
		got := h.observed[len(h.observed)-1]
		if got.Observation.Outcome != tc.want || got.Observation.Replayed != tc.replayed || got.Context.CommandID != b.CommandID {
			t.Fatal("after hook observed the wrong outcome", tc.outcome, got.Observation)
		}
	}
	unselected := b
	unselected.OperationID = "identity.password.signup"
	before := len(h.observed)
	hooks.after(t.Context(), unselected, identity.CommandResult{Outcome: identity.CommitOutcomeCommitted}, false)
	if len(h.observed) != before {
		t.Fatal("unselected operation ran after hooks")
	}
}

// An attempt can end Unknown and only an exact replay report the resolved
// outcome. A first-terminal-outcome observer acts exactly once.
func TestOperationHooksUnknownThenResolvedReplay(t *testing.T) {
	h := &recordingOperationHook{}
	hooks := testOperationHooks(t, h)
	b := identity.CommandBinding{OperationID: "identity.otp.send", TenantID: "tenant-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	hooks.after(t.Context(), b, identity.CommandResult{Outcome: identity.CommitOutcomeUnknown}, false)
	hooks.after(t.Context(), b, identity.CommandResult{Outcome: identity.CommitOutcomeCommitted}, true)
	hooks.after(t.Context(), b, identity.CommandResult{Outcome: identity.CommitOutcomeCommitted}, true)
	acted := map[identity.CommandID]identity.AttemptedCommitOutcome{}
	for _, in := range h.observed {
		if _, done := acted[in.Context.CommandID]; !done && in.Observation.Outcome != identity.AttemptedCommitOutcomeUnknown {
			acted[in.Context.CommandID] = in.Observation.Outcome
		}
	}
	if len(h.observed) != 3 || h.observed[0].Observation.Outcome != identity.AttemptedCommitOutcomeUnknown || h.observed[0].Observation.Replayed ||
		!h.observed[1].Observation.Replayed || len(acted) != 1 || acted[b.CommandID] != identity.AttemptedCommitOutcomeCommitted {
		t.Fatal("unknown attempt and resolved replays were not observable once", h.observed)
	}
}

func TestOperationHooksSelectOnlyBothSidedOperations(t *testing.T) {
	_, command, _ := featurePlanFixture(t)
	s, _ := command.Feature()
	runner, err := identity.NewHookRunner([]identity.Hook{&recordingOperationHook{}}, identity.HookRunnerConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	registry := func(c Contributor) *ContributorRegistry {
		r, err := NewContributorRegistry([]Contributor{c})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	preparing := registry(&requestPreparationParticipant{scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{s.Operation}}})
	plain := registry(&scopeFeatureParticipant{operations: []identity.FeatureOperation{s.Operation}})
	for name, tc := range map[string]struct {
		registry *ContributorRegistry
		op       string
		ok       bool
	}{
		"prepared owner":       {preparing, s.Operation.OperationID, true},
		"owner cannot prepare": {plain, s.Operation.OperationID, false},
		"unregistered":         {preparing, "identity.unregistered", false},
		"dedicated unlink":     {preparing, accountUnlinkRequestKeyOperation, false},
		"dedicated anonymize":  {preparing, identity.UserAnonymizeOperation, false},
		"dedicated ban":        {preparing, adminStatusBan, false},
		"SCIM standalone":      {preparing, scimStandalonePatchRoute, false},
		"SAML start":           {preparing, SSOSAMLSigninStartOperation().OperationID, false},
	} {
		hooks, err := newOperationHooks(runner, []string{tc.op})
		if err != nil {
			t.Fatal(err)
		}
		if err := hooks.validate(tc.registry); (err == nil) != tc.ok {
			t.Fatal(name, err)
		}
	}
	var none *operationHooks
	if err := none.validate(plain); err != nil {
		t.Fatal("unselected hooks refused", err)
	}
}
