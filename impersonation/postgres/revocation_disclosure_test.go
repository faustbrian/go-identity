package impersonationpostgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestPrivateRevokeDisclosureBindsCurrentAuthorityAndExactHistoricalParticipants(t *testing.T) {
	binding := privateRevokeTestBinding(t)
	now := time.Date(2026, 11, 28, 12, 34, 56, 0, time.UTC)
	for _, reviewers := range [][]identity.UserID{nil, {"reviewer-z", "revoker", "reviewer-a"}} {
		authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}}
		if err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, binding, "requester", reviewers); err != nil {
			t.Fatal("dedicated current private-result permission did not allow exact historical disclosure", err)
		}
		attributes := authorization.Attributes{
			"impersonation.grant-id":     authorization.StringValue(binding.RecordID),
			"identity.command.id":        authorization.StringValue(string(binding.CommandID)),
			"impersonation.requester-id": authorization.StringValue("requester"),
			scopeAttribute:               authorization.StringSetValue([]string{"request.reason"}),
		}
		if len(reviewers) > 0 {
			attributes[scopeAttribute] = authorization.StringSetValue([]string{"request.reason", "approval.reason"})
			attributes["impersonation.reviewers"] = authorization.StringSetValue([]string{"01:reviewer-z", "02:revoker", "03:reviewer-a"})
		}
		want := authorization.DecisionContext{
			PolicyRevision: 9, CorrelationID: binding.CorrelationID,
			Request: authorization.Request{
				Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "revoker"},
				Action:  "identity.impersonation.revoke-result-private", Tenant: "tenant-a",
				Resource:   authorization.Resource{Type: "identity.user", ID: "target"},
				Attributes: attributes, Environment: authorization.Environment{Time: now},
			},
		}
		if len(authorizer.calls) != 1 || !reflect.DeepEqual(authorizer.calls[0], want) || authorizer.calls[0].Validate() != nil {
			t.Fatal("private-result decision omitted or changed exact tenant, human revoker, target, grant, command, requester, ordered reviewers, scopes, trusted time or current revision")
		}
	}
	maximum := make([]identity.UserID, 32)
	for i := range maximum {
		maximum[i] = identity.UserID(fmt.Sprintf("reviewer-%02d", i))
	}
	authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}}
	if err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, binding, "requester", maximum); err != nil {
		t.Fatal("maximum bounded retained approval history was rejected", err)
	}
	ordered, _ := authorizer.calls[0].Request.Attributes["impersonation.reviewers"].StringSet()
	if len(ordered) != 32 || ordered[0] != "01:reviewer-00" || ordered[31] != "32:reviewer-31" {
		t.Fatal("maximum reviewer history lost its canonical identities or ordinals")
	}
}

func TestPrivateRevokeDisclosureRejectsMalformedBindingsAndParticipantsBeforePolicy(t *testing.T) {
	binding := privateRevokeTestBinding(t)
	now := time.Date(2026, 11, 28, 12, 34, 56, 0, time.UTC)
	tooMany := make([]identity.UserID, 33)
	for i := range tooMany {
		tooMany[i] = identity.UserID(fmt.Sprintf("reviewer-%02d", i))
	}
	for _, test := range []struct {
		name  string
		alter func(*identity.CommandBinding)
	}{
		{"missing tenant", func(b *identity.CommandBinding) { b.TenantID = "" }},
		{"missing target", func(b *identity.CommandBinding) { b.UserID = "" }},
		{"missing revoker", func(b *identity.CommandBinding) { b.ActorID = "" }},
		{"nonhuman revoker", func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectKind("service") }},
		{"target as revoker", func(b *identity.CommandBinding) { b.ActorID = identity.ActorID(b.UserID) }},
		{"different operation", func(b *identity.CommandBinding) { b.OperationID = approveAction }},
		{"different schema", func(b *identity.CommandBinding) { b.SchemaID = "impersonation-approve" }},
		{"different schema version", func(b *identity.CommandBinding) { b.SchemaVersion++ }},
		{"missing historical policy", func(b *identity.CommandBinding) { b.PolicyID = "" }},
		{"missing historical revision", func(b *identity.CommandBinding) { b.PolicyVersion = 0 }},
		{"malformed command", func(b *identity.CommandBinding) { b.CommandID = "malformed" }},
		{"malformed grant", func(b *identity.CommandBinding) { b.RecordID = "malformed" }},
		{"command as grant", func(b *identity.CommandBinding) { b.RecordID = string(b.CommandID) }},
		{"wrong correlation", func(b *identity.CommandBinding) { b.CorrelationID = b.RecordID }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := binding
			test.alter(&changed)
			authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}}
			if err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, changed, "requester", nil); !errors.Is(err, identity.ForbiddenError{}) || len(authorizer.calls) != 0 {
				t.Fatal("invalid original revoke binding reached disclosure policy or was accepted", err)
			}
		})
	}
	for _, test := range []struct {
		name      string
		requester identity.UserID
		reviewers []identity.UserID
	}{
		{"missing requester", "", nil},
		{"invalid requester", identity.UserID(strings.Repeat("x", 4097)), nil},
		{"target requester", "target", nil},
		{"missing reviewer", "requester", []identity.UserID{""}},
		{"invalid reviewer", "requester", []identity.UserID{identity.UserID(strings.Repeat("x", 4097))}},
		{"target reviewer", "requester", []identity.UserID{"target"}},
		{"requester reviewer", "requester", []identity.UserID{"requester"}},
		{"duplicate reviewers", "requester", []identity.UserID{"reviewer", "reviewer"}},
		{"too many reviewers", "requester", tooMany},
	} {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}}
			if err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, binding, test.requester, test.reviewers); !errors.Is(err, identity.ForbiddenError{}) || len(authorizer.calls) != 0 {
				t.Fatal("invalid retained request or approval participants reached disclosure policy or were accepted", err)
			}
		})
	}
}

func TestPrivateRevokeDisclosureFailsClosedAndPreservesCancellation(t *testing.T) {
	binding := privateRevokeTestBinding(t)
	now := time.Date(2026, 11, 28, 12, 34, 56, 0, time.UTC)
	var typedNil *privateRevokeTestAuthorizer
	for _, authorizer := range []authorization.Service{nil, typedNil} {
		if err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, binding, "requester", nil); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatal("unconfigured dedicated disclosure authorizer did not deny", err)
		}
	}
	for _, test := range []struct {
		name     string
		ctx      context.Context
		revision uint64
		now      time.Time
	}{
		{"nil context", nil, 9, now},
		{"zero revision", t.Context(), 0, now},
		{"zero time", t.Context(), 9, time.Time{}},
		{"non UTC time", t.Context(), 9, now.In(time.FixedZone("local", 3600))},
	} {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}}
			if err := authorizePrivateRevokeResult(test.ctx, authorizer, test.revision, test.now, binding, "requester", nil); !errors.Is(err, identity.ForbiddenError{}) || len(authorizer.calls) != 0 {
				t.Fatal("missing trusted disclosure authority context was accepted or reached policy", err)
			}
		})
	}
	for _, test := range []struct {
		name     string
		decision authorization.Decision
	}{
		{"deny", authorization.Decision{Outcome: authorization.Deny, Revision: 9}},
		{"unspecified", authorization.Decision{Revision: 9}},
		{"stale", authorization.Decision{Outcome: authorization.Allow, Revision: 1}},
		{"missing revision", authorization.Decision{Outcome: authorization.Allow}},
	} {
		t.Run(test.name, func(t *testing.T) {
			authorizer := &privateRevokeTestAuthorizer{decision: test.decision}
			if err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, binding, "requester", nil); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("denied or mismatched disclosure decision was accepted", err)
			}
		})
	}
	backend := errors.New("private backend detail")
	authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}, err: backend}
	err := authorizePrivateRevokeResult(t.Context(), authorizer, 9, now, binding, "requester", nil)
	if !errors.Is(err, identity.UnavailableError{}) || errors.Is(err, backend) || strings.Contains(err.Error(), backend.Error()) {
		t.Fatal("disclosure backend error was not sanitized", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	authorizer = &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}}
	if err := authorizePrivateRevokeResult(ctx, authorizer, 9, now, binding, "requester", nil); !errors.Is(err, context.Canceled) || len(authorizer.calls) != 0 {
		t.Fatal("already canceled disclosure reached policy or lost cancellation", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	authorizer = &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}, err: backend, cancel: cancel}
	if err := authorizePrivateRevokeResult(ctx, authorizer, 9, now, binding, "requester", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation during policy was replaced with disclosure success or backend failure", err)
	}
}

type privateRevokeTestAuthorizer struct {
	decision authorization.Decision
	err      error
	cancel   context.CancelFunc
	calls    []authorization.DecisionContext
}

func (a *privateRevokeTestAuthorizer) Decide(_ context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	a.calls = append(a.calls, caller)
	if a.cancel != nil {
		a.cancel()
	}
	return a.decision, a.err
}

func privateRevokeTestBinding(t *testing.T) identity.CommandBinding {
	t.Helper()
	command, grant := m24PolicyCommand(t), m24PolicyCommand(t)
	return identity.CommandBinding{
		CommandID: command, TenantID: "tenant-a", UserID: "target", ActorID: "revoker", ActorKind: authorization.SubjectUser,
		OperationID: revokeAction, RecordID: string(grant), PolicyID: "support", PolicyVersion: 1,
		SchemaID: "impersonation-revoke", SchemaVersion: 1, CorrelationID: string(command),
	}
}
