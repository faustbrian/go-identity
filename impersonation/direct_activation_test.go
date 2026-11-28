package impersonation_test

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestPolicyWithoutApprovalIsExplicitAndSeparatelyBound(t *testing.T) {
	policy, err := impersonation.NewPolicyWithoutApproval("support", 3)
	if err != nil {
		t.Fatal(err)
	}
	if policy.ID() != "support" || policy.Version() != 3 || policy.RequiredApprovals() != 0 || !policy.AllowsDirectActivation() {
		t.Fatal("explicit direct policy lost its identity, revision or approval profile")
	}
	input := requestInput(t)
	input.Policy = policy
	request, err := impersonation.NewRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	canonical := quorumPolicyFixtureBindingBytes("identity.impersonation.request.binding.v3")
	canonical = binary.BigEndian.AppendUint64(canonical, 0)
	if want := sha256.Sum256(canonical); request.Digest() != want {
		t.Fatalf("explicit zero-approval request lacks separate v3 binding: got=%x want=%x", request.Digest(), want)
	}
	for _, positive := range []int{1, 2, 32} {
		input.Policy, err = impersonation.NewPolicyWithQuorum("support", 3, positive)
		if err != nil {
			t.Fatal(err)
		}
		positiveRequest, err := impersonation.NewRequest(input)
		if err != nil {
			t.Fatal(err)
		}
		if input.Policy.AllowsDirectActivation() || positiveRequest.Digest() == request.Digest() {
			t.Fatal("positive approval policy was silently converted to direct activation")
		}
	}
	if _, err := impersonation.NewPolicyWithQuorum("support", 3, 0); !errors.Is(err, impersonation.ErrInvalidInput) {
		t.Fatal("existing quorum constructor silently accepted zero")
	}
	var zero impersonation.Policy
	if zero.AllowsDirectActivation() {
		t.Fatal("invalid zero policy enabled direct activation")
	}
	input.Policy = zero
	if _, err := impersonation.NewRequest(input); !errors.Is(err, impersonation.ErrInvalidInput) {
		t.Fatal("zero policy became valid intent")
	}
}

func TestPolicyWithoutApprovalRejectsInvalidIdentityAndRevision(t *testing.T) {
	for _, id := range []string{"", "bad id", strings.Repeat("x", 129)} {
		policy, err := impersonation.NewPolicyWithoutApproval(id, 3)
		if !errors.Is(err, impersonation.ErrInvalidInput) || policy != (impersonation.Policy{}) {
			t.Fatalf("invalid direct policy returned %v, %v", policy, err)
		}
	}
	policy, err := impersonation.NewPolicyWithoutApproval("support", 0)
	if !errors.Is(err, impersonation.ErrInvalidInput) || policy != (impersonation.Policy{}) {
		t.Fatal("zero policy revision was accepted")
	}
}

func directActivationFixture(t *testing.T) (impersonation.Request, impersonation.ActivationInput) {
	t.Helper()
	input := requestInput(t)
	var err error
	input.Policy, err = impersonation.NewPolicyWithoutApproval("support", 3)
	if err != nil {
		t.Fatal(err)
	}
	request, err := impersonation.NewRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 28, 9, 0, 0, 123, time.FixedZone("local", 2*60*60))
	return request, impersonation.ActivationInput{
		GrantID: "AQEBAQEBAQEBAQEBAQEBAQ", Actor: request.Actor(),
		CurrentTarget: request.Target(), CurrentPolicy: request.Policy(),
		ParentSessionID: "ordinary-session:actor", ParentSessionVersion: 9,
		ParentExpiresAt: at.Add(time.Hour), At: at,
	}
}

func TestActivateWithoutApprovalCreatesFirstActiveVersionAndBoundedLineage(t *testing.T) {
	for _, parentLifetime := range []time.Duration{time.Nanosecond, 5 * time.Minute, impersonation.MaximumDuration, time.Hour} {
		t.Run(parentLifetime.String(), func(t *testing.T) {
			request, input := directActivationFixture(t)
			input.ParentExpiresAt = input.At.Add(parentLifetime)
			active, session, err := impersonation.ActivateWithoutApproval(request, input)
			if err != nil {
				t.Fatal(err)
			}
			if active.ID() != input.GrantID || active.Status() != impersonation.StatusActive || active.Version() != 1 || active.Request().Digest() != request.Digest() || len(active.Approvals()) != 0 {
				t.Fatal("direct start did not create exactly the original active-v1 intent without approvers")
			}
			wantExpiry := input.At.Add(request.Duration())
			if input.ParentExpiresAt.Before(wantExpiry) {
				wantExpiry = input.ParentExpiresAt
			}
			bindings := session.Bindings()
			if bindings.GrantID != active.ID() || bindings.GrantVersion != 1 || bindings.TenantID != request.Tenant() || bindings.ActorID != request.Actor().User() || bindings.TargetID != request.Target().User() || bindings.TargetVersion != request.Target().Version() || bindings.Policy != request.Policy() {
				t.Fatal("direct activation lost exact grant, actor, target or policy binding")
			}
			if bindings.ParentSessionID != input.ParentSessionID || bindings.ParentSessionVersion != input.ParentSessionVersion || !bindings.StartedAt.Equal(input.At) || !bindings.ExpiresAt.Equal(wantExpiry) || !active.RequestedAt().Equal(input.At) || !active.ExpiresAt().Equal(wantExpiry) {
				t.Fatal("direct active lifetime or original parent lineage was changed")
			}
			if bindings.StartedAt.Location() != time.UTC || bindings.ExpiresAt.Location() != time.UTC || active.RequestedAt().Location() != time.UTC || active.ExpiresAt().Location() != time.UTC {
				t.Fatal("trusted output times were not canonical UTC")
			}
			if !reflect.DeepEqual(bindings.Scope.Permissions(), request.Scope().Permissions()) {
				t.Fatal("direct activation changed the requested scope")
			}
			permissions := bindings.Scope.Permissions()
			permissions[0] = "admin:*"
			if session.Bindings().Scope.Permissions()[0] != "address:read" || request.Scope().Permissions()[0] != "address:read" {
				t.Fatal("active scope aliases caller mutation")
			}
		})
	}
}

func TestActivateWithoutApprovalRejectsInvalidAndUnboundInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *impersonation.Request, *impersonation.ActivationInput)
		want   error
	}{
		{"zero request", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			*r = impersonation.Request{}
		}, impersonation.ErrInvalidInput},
		{"zero grant ID", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) { in.GrantID = "" }, impersonation.ErrInvalidInput},
		{"malformed grant ID", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.GrantID = "not-a-grant"
		}, impersonation.ErrInvalidInput},
		{"nonzero predecessor", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ExpectedVersion = 1
		}, impersonation.ErrConflict},
		{"approval supplied", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			pending, approvalInput := fixture(t)
			var err error
			_, in.Approval, err = impersonation.Approve(pending, approvalInput)
			if err != nil {
				t.Fatal(err)
			}
		}, impersonation.ErrConflict},
		{"missing actor", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.Actor = impersonation.Actor{}
		}, impersonation.ErrInvalidInput},
		{"different actor", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.Actor, _ = impersonation.NewActor("tenant", "other")
		}, impersonation.ErrConflict},
		{"cross-tenant actor", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.Actor, _ = impersonation.NewActor("other", "actor")
		}, impersonation.ErrConflict},
		{"target as actor", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.Actor, _ = impersonation.NewActor("tenant", "target")
		}, impersonation.ErrConflict},
		{"missing target", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentTarget = impersonation.Target{}
		}, impersonation.ErrConflict},
		{"different target", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentTarget, _ = impersonation.NewTarget("tenant", "other", 7)
		}, impersonation.ErrConflict},
		{"changed target version", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentTarget, _ = impersonation.NewTarget("tenant", "target", 8)
		}, impersonation.ErrConflict},
		{"cross-tenant target", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentTarget, _ = impersonation.NewTarget("other", "target", 7)
		}, impersonation.ErrConflict},
		{"zero current policy", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentPolicy = impersonation.Policy{}
		}, impersonation.ErrConflict},
		{"different policy", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentPolicy, _ = impersonation.NewPolicyWithoutApproval("other", 3)
		}, impersonation.ErrConflict},
		{"changed policy revision", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentPolicy, _ = impersonation.NewPolicyWithoutApproval("support", 4)
		}, impersonation.ErrConflict},
		{"approval requirement changed", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.CurrentPolicy, _ = impersonation.NewPolicy("support", 3)
		}, impersonation.ErrConflict},
		{"missing parent", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentSessionID = ""
		}, impersonation.ErrInvalidInput},
		{"oversized parent", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentSessionID = strings.Repeat("x", 129)
		}, impersonation.ErrInvalidInput},
		{"unsafe parent", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentSessionID = "parent\n"
		}, impersonation.ErrInvalidInput},
		{"zero parent version", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentSessionVersion = 0
		}, impersonation.ErrInvalidInput},
		{"zero parent expiry", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentExpiresAt = time.Time{}
		}, impersonation.ErrInvalidInput},
		{"zero trusted time", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) { in.At = time.Time{} }, impersonation.ErrInvalidInput},
		{"parent expires at start", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentExpiresAt = in.At
		}, impersonation.ErrExpired},
		{"parent expired", func(t *testing.T, r *impersonation.Request, in *impersonation.ActivationInput) {
			in.ParentExpiresAt = in.At.Add(-time.Nanosecond)
		}, impersonation.ErrExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, input := directActivationFixture(t)
			tc.change(t, &request, &input)
			grant, session, err := impersonation.ActivateWithoutApproval(request, input)
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(grant, impersonation.Grant{}) || !reflect.DeepEqual(session, impersonation.ActiveSession{}) {
				t.Fatalf("invalid direct activation returned error %v or nonzero metadata", err)
			}
		})
	}
}

func TestDirectActivationCannotBypassApprovalPoliciesOrCreatePendingGrant(t *testing.T) {
	request, input := directActivationFixture(t)
	if pending, err := impersonation.NewPendingGrant(input.GrantID, request, input.At); !errors.Is(err, impersonation.ErrInvalidInput) || !reflect.DeepEqual(pending, impersonation.Grant{}) {
		t.Fatal("zero-approval policy entered pending approval lifecycle")
	}
	for _, required := range []int{1, 2, 32} {
		requestInput := request.Input()
		var err error
		requestInput.Policy, err = impersonation.NewPolicyWithQuorum("support", 3, required)
		if err != nil {
			t.Fatal(err)
		}
		positive, err := impersonation.NewRequest(requestInput)
		if err != nil {
			t.Fatal(err)
		}
		input.CurrentPolicy = positive.Policy()
		grant, session, err := impersonation.ActivateWithoutApproval(positive, input)
		if !errors.Is(err, impersonation.ErrConflict) || !reflect.DeepEqual(grant, impersonation.Grant{}) || !reflect.DeepEqual(session, impersonation.ActiveSession{}) {
			t.Fatal("direct activation bypassed positive approval requirement")
		}
	}
}
