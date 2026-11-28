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

func TestRestoreRevokedGrantPreservesExactHistory(t *testing.T) {
	for _, required := range []int{1, 3, 32} {
		t.Run(fmt.Sprint(required), func(t *testing.T) {
			original := quorumPendingGrant(t, required)
			current := original
			history := impersonation.RevocationHistory{GrantID: original.ID(), Request: original.Request(), RequestedAt: original.RequestedAt()}
			for count := 0; count <= required; count++ {
				history.BeforeVersion = current.Version()
				assertRevokedHistory(t, history, original.ExpiresAt(), current.Approvals())
				if count < required {
					input := quorumApprovalInput(t, current, fmt.Sprintf("reviewer-%d", count))
					history.Approvals = append(history.Approvals, input)
					var err error
					current, _, err = impersonation.Approve(current, input)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			activation := quorumActivationInput(current)
			activation.ParentExpiresAt = activation.At.Add(time.Minute)
			active, session, err := impersonation.ActivateWithQuorum(current, activation, current.Approvals())
			if err != nil {
				t.Fatal(err)
			}
			bindings := session.Bindings()
			history.Activation, history.BeforeVersion = &bindings, active.Version()
			if bindings.ExpiresAt.Equal(original.ExpiresAt()) {
				t.Fatal("fixture must distinguish activation expiry from the approval deadline")
			}
			assertRevokedHistory(t, history, original.ExpiresAt(), current.Approvals())
			wrong := bindings
			wrong.TargetVersion++
			history.Activation = &wrong
			assertInvalidRevocationHistory(t, history)
			history.Activation = nil
			assertInvalidRevocationHistory(t, history)
		})
	}
}

func TestRestoreRevokedDirectGrantKeepsBoundedActiveExpiry(t *testing.T) {
	request, activation := directActivationFixture(t)
	activation.ParentExpiresAt = activation.At.Add(time.Minute)
	active, session, err := impersonation.ActivateWithoutApproval(request, activation)
	if err != nil {
		t.Fatal(err)
	}
	bindings := session.Bindings()
	history := impersonation.RevocationHistory{GrantID: active.ID(), Request: request, RequestedAt: active.RequestedAt(), BeforeVersion: 1, Activation: &bindings}
	assertRevokedHistory(t, history, active.ExpiresAt(), nil)
	for _, corrupt := range []func(*impersonation.RevocationHistory, *impersonation.ActiveBindings){
		func(h *impersonation.RevocationHistory, _ *impersonation.ActiveBindings) { h.Activation = nil },
		func(h *impersonation.RevocationHistory, _ *impersonation.ActiveBindings) { h.BeforeVersion++ },
		func(_ *impersonation.RevocationHistory, b *impersonation.ActiveBindings) { b.ExpiresAt = b.StartedAt },
		func(_ *impersonation.RevocationHistory, b *impersonation.ActiveBindings) {
			b.ExpiresAt = b.StartedAt.Add(request.Duration() + time.Nanosecond)
		},
		func(_ *impersonation.RevocationHistory, b *impersonation.ActiveBindings) { b.ParentSessionVersion = 0 },
	} {
		invalid, modified := history, bindings
		invalid.Activation = &modified
		corrupt(&invalid, &modified)
		assertInvalidRevocationHistory(t, invalid)
	}
}

func assertRevokedHistory(t *testing.T, history impersonation.RevocationHistory, expiry time.Time, approvals []impersonation.Approval) {
	t.Helper()
	grant, err := impersonation.RestoreRevokedGrant(history)
	result := impersonation.RevokeResult{Grant: grant}
	if err != nil || result.Grant.ID() != history.GrantID || result.Grant.Status() != impersonation.StatusRevoked || result.Grant.Version() != history.BeforeVersion+1 ||
		!result.Grant.RequestedAt().Equal(history.RequestedAt) || !result.Grant.ExpiresAt().Equal(expiry) || result.Grant.Request().Digest() != history.Request.Digest() ||
		result.Grant.Request().Reason() != history.Request.Reason() || !slices.Equal(result.Grant.Approvals(), approvals) {
		t.Fatal("revoked result changed retained history", err)
	}
	encoded, err := json.Marshal(result)
	printed := fmt.Sprintf("%+v %#v", result, result) + string(encoded)
	if err != nil || strings.Contains(printed, history.Request.Reason().StorageText()) {
		t.Fatal("implicit output exposed original requester reason", err)
	}
	if len(approvals) != 0 && strings.Contains(printed, approvals[0].Reason().StorageText()) {
		t.Fatal("implicit output exposed an original reviewer reason")
	}
}

func assertInvalidRevocationHistory(t *testing.T, history impersonation.RevocationHistory) {
	t.Helper()
	if grant, err := impersonation.RestoreRevokedGrant(history); err == nil || !reflect.DeepEqual(grant, impersonation.Grant{}) {
		t.Fatal("invalid history produced a terminal grant", err)
	}
}
