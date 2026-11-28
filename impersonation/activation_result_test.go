package impersonation_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestRestoreStartedAndStoppedGrantPreservesExactIssuedHistory(t *testing.T) {
	for _, required := range []int{0, 1, 3, 32} {
		t.Run(fmt.Sprint(required), func(t *testing.T) {
			history, active, issued := activationResultFixture(t, required)
			started, err := impersonation.RestoreStartedGrant(history)
			if err != nil || !reflect.DeepEqual(started.Grant, active) || !reflect.DeepEqual(started.Session.Bindings(), issued.Bindings()) {
				t.Fatal("historical Start changed the original active grant, decisions, deadline or issued child metadata", err)
			}
			if required != 0 && active.ExpiresAt().Equal(history.Activation.ExpiresAt) {
				t.Fatal("approval fixture must distinguish original grant deadline from issued child expiry")
			}
			for _, stoppedAt := range []time.Time{history.Activation.StartedAt, history.Activation.ExpiresAt.Add(-time.Nanosecond)} {
				stopped, err := impersonation.RestoreStoppedGrant(history, stoppedAt)
				if err != nil || stopped.Grant.Status() != impersonation.StatusStopped || stopped.Grant.Version() != active.Version()+1 || stopped.Grant.ID() != active.ID() ||
					!reflect.DeepEqual(stopped.Grant.Request(), active.Request()) || !slices.Equal(stopped.Grant.Approvals(), active.Approvals()) ||
					!stopped.Grant.RequestedAt().Equal(active.RequestedAt()) || !stopped.Grant.ExpiresAt().Equal(active.ExpiresAt()) {
					t.Fatal("historical Stop changed original intent, private decisions, expiry or the one terminal version increment", err)
				}
				assertActivationResultRedacted(t, stopped, history)
			}
			assertActivationResultRedacted(t, started, history)
			callerBindings := started.Session.Bindings()
			callerBindings.ParentSessionID = "changed-parent"
			permissions := callerBindings.Scope.Permissions()
			permissions[0] = "admin:*"
			if !reflect.DeepEqual(started.Session.Bindings(), history.Activation) || !reflect.DeepEqual(issued.Bindings(), history.Activation) {
				t.Fatal("restored child metadata aliases caller-owned bindings or changes original issued metadata")
			}
		})
	}
}

func TestRestoreActivationResultsRejectMismatchedOrUnboundedHistory(t *testing.T) {
	for _, required := range []int{0, 1, 3} {
		t.Run(fmt.Sprint(required), func(t *testing.T) {
			history, _, _ := activationResultFixture(t, required)
			for _, test := range []struct {
				name   string
				change func(*impersonation.ActivationHistory)
			}{
				{"zero request", func(h *impersonation.ActivationHistory) { h.Request = impersonation.Request{} }},
				{"zero requested time", func(h *impersonation.ActivationHistory) { h.RequestedAt = time.Time{} }},
				{"invalid grant", func(h *impersonation.ActivationHistory) { h.Activation.GrantID = "malformed" }},
				{"wrong version", func(h *impersonation.ActivationHistory) { h.Activation.GrantVersion++ }},
				{"wrong tenant", func(h *impersonation.ActivationHistory) { h.Activation.TenantID = "foreign" }},
				{"wrong actor", func(h *impersonation.ActivationHistory) { h.Activation.ActorID = "foreign" }},
				{"wrong target", func(h *impersonation.ActivationHistory) { h.Activation.TargetID = "foreign" }},
				{"wrong target version", func(h *impersonation.ActivationHistory) { h.Activation.TargetVersion++ }},
				{"wrong policy", func(h *impersonation.ActivationHistory) {
					h.Activation.Policy, _ = impersonation.NewPolicy("different", 9)
				}},
				{"wrong scope", func(h *impersonation.ActivationHistory) {
					h.Activation.Scope, _ = impersonation.NewScope([]string{"different:read"})
				}},
				{"missing parent", func(h *impersonation.ActivationHistory) { h.Activation.ParentSessionID = "" }},
				{"malformed parent", func(h *impersonation.ActivationHistory) { h.Activation.ParentSessionID = "parent with spaces" }},
				{"zero parent version", func(h *impersonation.ActivationHistory) { h.Activation.ParentSessionVersion = 0 }},
				{"zero start", func(h *impersonation.ActivationHistory) { h.Activation.StartedAt = time.Time{} }},
				{"before original request", func(h *impersonation.ActivationHistory) { h.Activation.StartedAt = h.RequestedAt.Add(-time.Nanosecond) }},
				{"zero child expiry", func(h *impersonation.ActivationHistory) { h.Activation.ExpiresAt = time.Time{} }},
				{"empty child lifetime", func(h *impersonation.ActivationHistory) { h.Activation.ExpiresAt = h.Activation.StartedAt }},
				{"excess child lifetime", func(h *impersonation.ActivationHistory) {
					h.Activation.ExpiresAt = h.Activation.StartedAt.Add(h.Request.Duration() + time.Nanosecond)
				}},
			} {
				t.Run(test.name, func(t *testing.T) {
					changed := history
					changed.Approvals = slices.Clone(history.Approvals)
					test.change(&changed)
					assertInvalidActivationResultHistory(t, changed)
				})
			}
			for _, stoppedAt := range []time.Time{{}, history.Activation.StartedAt.Add(-time.Nanosecond), history.Activation.ExpiresAt, history.Activation.ExpiresAt.Add(time.Nanosecond)} {
				if stopped, err := impersonation.RestoreStoppedGrant(history, stoppedAt); err == nil || !reflect.DeepEqual(stopped, impersonation.StopResult{}) {
					t.Fatal("Stop accepted an absent time or a time outside the original issued child's half-open lifetime", err)
				}
			}
			if required == 0 {
				changed := history
				changed.RequestedAt = changed.RequestedAt.Add(-time.Nanosecond)
				assertInvalidActivationResultHistory(t, changed)
				changed = history
				changed.Approvals = []impersonation.ApprovalInput{{}}
				assertInvalidActivationResultHistory(t, changed)
				return
			}
			for _, change := range []func(*impersonation.ActivationHistory){
				func(h *impersonation.ActivationHistory) { h.Approvals = h.Approvals[:len(h.Approvals)-1] },
				func(h *impersonation.ActivationHistory) { h.Approvals = append(h.Approvals, h.Approvals[0]) },
				func(h *impersonation.ActivationHistory) { h.Approvals[0].Request = impersonation.Request{} },
				func(h *impersonation.ActivationHistory) { h.Approvals[0].GrantID = "BBBBBBBBBBBBBBBBBBBBBQ" },
				func(h *impersonation.ActivationHistory) { h.Approvals[0].ExpectedVersion++ },
				func(h *impersonation.ActivationHistory) {
					h.Activation.StartedAt = h.Approvals[0].At.Add(-time.Nanosecond)
				},
				func(h *impersonation.ActivationHistory) {
					h.Activation.StartedAt = h.RequestedAt.Add(impersonation.ApprovalLifetime)
					h.Activation.ExpiresAt = h.Activation.StartedAt.Add(time.Minute)
				},
			} {
				changed := history
				changed.Approvals = slices.Clone(history.Approvals)
				change(&changed)
				assertInvalidActivationResultHistory(t, changed)
			}
			if required > 1 {
				changed := history
				changed.Approvals = slices.Clone(history.Approvals)
				changed.Approvals[0], changed.Approvals[1] = changed.Approvals[1], changed.Approvals[0]
				assertInvalidActivationResultHistory(t, changed)
			}
		})
	}
}

func activationResultFixture(t *testing.T, required int) (impersonation.ActivationHistory, impersonation.Grant, impersonation.ActiveSession) {
	t.Helper()
	if required == 0 {
		request, input := directActivationFixture(t)
		input.ParentExpiresAt = input.At.Add(time.Minute)
		active, session, err := impersonation.ActivateWithoutApproval(request, input)
		if err != nil {
			t.Fatal(err)
		}
		return impersonation.ActivationHistory{Request: request, RequestedAt: active.RequestedAt(), Activation: session.Bindings()}, active, session
	}
	pending := quorumPendingGrant(t, required)
	history := impersonation.ActivationHistory{Request: pending.Request(), RequestedAt: pending.RequestedAt()}
	grant := pending
	for index := range required {
		input := quorumApprovalInput(t, grant, fmt.Sprintf("reviewer-%d", index))
		history.Approvals = append(history.Approvals, input)
		var err error
		grant, _, err = impersonation.Approve(grant, input)
		if err != nil {
			t.Fatal(err)
		}
	}
	input := quorumActivationInput(grant)
	input.ParentExpiresAt = input.At.Add(time.Minute)
	active, session, err := impersonation.ActivateWithQuorum(grant, input, grant.Approvals())
	if err != nil {
		t.Fatal(err)
	}
	history.Activation = session.Bindings()
	return history, active, session
}

func assertInvalidActivationResultHistory(t *testing.T, history impersonation.ActivationHistory) {
	t.Helper()
	if started, err := impersonation.RestoreStartedGrant(history); err == nil || !reflect.DeepEqual(started, impersonation.StartResult{}) {
		t.Fatal("invalid retained history produced active grant or child metadata", err)
	}
	if stopped, err := impersonation.RestoreStoppedGrant(history, history.Activation.StartedAt); err == nil || !reflect.DeepEqual(stopped, impersonation.StopResult{}) {
		t.Fatal("invalid retained history produced a stopped grant", err)
	}
}

func assertActivationResultRedacted(t *testing.T, result any, history impersonation.ActivationHistory) {
	t.Helper()
	encoded, err := json.Marshal(result)
	printed := fmt.Sprintf("%+v %#v", result, result) + string(encoded)
	if err != nil || strings.Contains(printed, history.Request.Reason().StorageText()) || strings.Contains(printed, history.Activation.ParentSessionID) {
		t.Fatal("implicit Start or Stop output exposed a private request reason or parent lineage", err)
	}
	for _, approval := range history.Approvals {
		if strings.Contains(printed, approval.Reason.StorageText()) {
			t.Fatal("implicit Start or Stop output exposed a retained approval reason")
		}
	}
}
