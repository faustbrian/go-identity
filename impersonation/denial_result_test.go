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

func TestRestoreDeniedGrantPreservesOriginalPendingAndPartialHistory(t *testing.T) {
	for _, required := range []int{1, 3, 32} {
		t.Run(fmt.Sprint(required), func(t *testing.T) {
			original := quorumPendingGrant(t, required)
			current := original
			history := impersonation.DenialHistory{
				GrantID: original.ID(), Request: original.Request(), RequestedAt: original.RequestedAt(),
			}
			for count := 0; count < required; count++ {
				history.BeforeVersion = current.Version()
				for _, deniedAt := range []time.Time{original.RequestedAt().Add(time.Duration(count) * time.Second), original.ExpiresAt().Add(-time.Nanosecond)} {
					history.DeniedAt = deniedAt
					denied, err := impersonation.RestoreDeniedGrant(history)
					result := impersonation.DenyResult{Grant: denied}
					if err != nil || denied.ID() != original.ID() || denied.Status() != impersonation.StatusDenied || denied.Version() != current.Version()+1 ||
						!reflect.DeepEqual(denied.Request(), original.Request()) || !denied.RequestedAt().Equal(original.RequestedAt()) || !denied.ExpiresAt().Equal(original.ExpiresAt()) ||
						!slices.Equal(denied.Approvals(), current.Approvals()) {
						t.Fatal("denial changed original intent, private decisions, deadline or exact pending version", err)
					}
					encoded, err := json.Marshal(result)
					printed := fmt.Sprintf("%+v %#v", result, result) + string(encoded)
					if err != nil || strings.Contains(printed, original.Request().Reason().StorageText()) {
						t.Fatal("implicit denial result output exposed the original request reason", err)
					}
					for _, decision := range current.Approvals() {
						if strings.Contains(printed, decision.Reason().StorageText()) {
							t.Fatal("implicit denial result output exposed a retained approval reason")
						}
					}
					copyOfApprovals := denied.Approvals()
					if len(copyOfApprovals) != 0 {
						copyOfApprovals[0] = impersonation.Approval{}
						if !slices.Equal(denied.Approvals(), current.Approvals()) {
							t.Fatal("caller-owned approval projection changed the restored denied grant")
						}
					}
				}
				if count+1 < required {
					input := quorumApprovalInput(t, current, fmt.Sprintf("reviewer-%d", count))
					history.Approvals = append(history.Approvals, input)
					var err error
					current, _, err = impersonation.Approve(current, input)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			if original.Status() != impersonation.StatusPendingApproval || original.Version() != 1 || len(original.Approvals()) != 0 {
				t.Fatal("denial history reconstruction mutated the original pending grant")
			}
		})
	}
}

func TestRestoreDeniedGrantRejectsMismatchedOrNonPendingHistory(t *testing.T) {
	original := quorumPendingGrant(t, 3)
	first := quorumApprovalInput(t, original, "first-reviewer")
	partial, _, err := impersonation.Approve(original, first)
	if err != nil {
		t.Fatal(err)
	}
	second := quorumApprovalInput(t, partial, "second-reviewer")
	partial, _, err = impersonation.Approve(partial, second)
	if err != nil {
		t.Fatal(err)
	}
	history := impersonation.DenialHistory{
		GrantID: original.ID(), Request: original.Request(), RequestedAt: original.RequestedAt(),
		DeniedAt: original.RequestedAt().Add(time.Minute), BeforeVersion: partial.Version(),
		Approvals: []impersonation.ApprovalInput{first, second},
	}
	steppedBack := history
	steppedBack.DeniedAt = second.At.Add(-time.Nanosecond)
	denied, err := impersonation.RestoreDeniedGrant(steppedBack)
	if err != nil || denied.Status() != impersonation.StatusDenied || denied.Version() != partial.Version()+1 || !slices.Equal(denied.Approvals(), partial.Approvals()) {
		t.Fatal("wall-clock movement replaced authoritative retained decision order", err)
	}
	for _, test := range []struct {
		name   string
		change func(*impersonation.DenialHistory)
	}{
		{"zero grant", func(h *impersonation.DenialHistory) { h.GrantID = "" }},
		{"zero request", func(h *impersonation.DenialHistory) { h.Request = impersonation.Request{} }},
		{"zero request time", func(h *impersonation.DenialHistory) { h.RequestedAt = time.Time{} }},
		{"zero denial time", func(h *impersonation.DenialHistory) { h.DeniedAt = time.Time{} }},
		{"denial before request", func(h *impersonation.DenialHistory) { h.DeniedAt = original.RequestedAt().Add(-time.Nanosecond) }},
		{"exclusive deadline", func(h *impersonation.DenialHistory) { h.DeniedAt = original.ExpiresAt() }},
		{"after deadline", func(h *impersonation.DenialHistory) { h.DeniedAt = original.ExpiresAt().Add(time.Nanosecond) }},
		{"zero before version", func(h *impersonation.DenialHistory) { h.BeforeVersion = 0 }},
		{"stale before version", func(h *impersonation.DenialHistory) { h.BeforeVersion-- }},
		{"future before version", func(h *impersonation.DenialHistory) { h.BeforeVersion++ }},
		{"wrong grant", func(h *impersonation.DenialHistory) { h.GrantID = "BBBBBBBBBBBBBBBBBBBBBQ" }},
		{"reordered decisions", func(h *impersonation.DenialHistory) { h.Approvals[0], h.Approvals[1] = h.Approvals[1], h.Approvals[0] }},
		{"wrong decision intent", func(h *impersonation.DenialHistory) { h.Approvals[0].Request = impersonation.Request{} }},
		{"duplicate reviewer", func(h *impersonation.DenialHistory) { h.Approvals[1].Approver = h.Approvals[0].Approver }},
		{"expired decision", func(h *impersonation.DenialHistory) { h.Approvals[1].At = original.ExpiresAt() }},
		{"completed quorum", func(h *impersonation.DenialHistory) {
			h.Approvals = append(h.Approvals, quorumApprovalInput(t, partial, "third-reviewer"))
			h.BeforeVersion++
		}},
		{"direct request", func(h *impersonation.DenialHistory) {
			h.Request, _ = directActivationFixture(t)
			h.Approvals, h.BeforeVersion = nil, 1
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := history
			changed.Approvals = slices.Clone(history.Approvals)
			test.change(&changed)
			if denied, err := impersonation.RestoreDeniedGrant(changed); err == nil || !reflect.DeepEqual(denied, impersonation.Grant{}) {
				t.Fatal("invalid denial history produced a terminal grant", err)
			}
		})
	}
}
