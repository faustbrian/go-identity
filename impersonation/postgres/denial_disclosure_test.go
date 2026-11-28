package impersonationpostgres

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestPrivateDenialDisclosureCannotUseRevokePolicy(t *testing.T) {
	binding := privateRevokeTestBinding(t)
	binding.OperationID, binding.SchemaID = denyAction, "impersonation-deny"
	authorizer := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: 7}}
	now := time.Date(2026, 11, 28, 12, 34, 0, 0, time.UTC)
	reviewers := []identity.UserID{"original-reviewer"}
	if err := authorizePrivateTerminalResult(t.Context(), authorizer, 7, now, revokeAction, binding, "requester", reviewers); !errors.Is(err, identity.ForbiddenError{}) || len(authorizer.calls) != 0 {
		t.Fatal("a denial receipt entered the private revoke authorization path", err)
	}
	if err := authorizePrivateTerminalResult(t.Context(), authorizer, 7, now, denyAction, binding, "revoker", reviewers); !errors.Is(err, identity.ForbiddenError{}) || len(authorizer.calls) != 0 {
		t.Fatal("the original requester could authorize its own denied result", err)
	}
	if err := authorizePrivateTerminalResult(t.Context(), authorizer, 7, now, denyAction, binding, "requester", reviewers); err != nil || len(authorizer.calls) != 1 {
		t.Fatal("authorized original denier was rejected", err)
	}
	call := authorizer.calls[0]
	scopes, _ := call.Request.Attributes[scopeAttribute].StringSet()
	ordered, _ := call.Request.Attributes["impersonation.reviewers"].StringSet()
	if call.Request.Action != "identity.impersonation.deny-result-private" || call.PolicyRevision != 7 ||
		!slices.Equal(scopes, []string{"approval.reason", "request.reason"}) || !slices.Equal(ordered, []string{"01:original-reviewer"}) {
		t.Fatal("private denial policy received the wrong action, revision or scopes")
	}
}
