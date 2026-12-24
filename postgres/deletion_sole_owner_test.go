package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"

	identity "github.com/faustbrian/go-identity"
)

// The deletion sole-owner code is journaled only on a NotCommitted conflict
// of a deletion request or confirmation, survives the canonical receipt, and
// is never accepted from a feature operation.
func TestDeletionSoleOwnerCodeScope(t *testing.T) {
	for _, c := range []struct {
		code FeatureFailureCode
		want error
	}{{FeatureFailureDeletionSoleOwner, identity.SoleOrganizationOwnerError{}}, {FeatureFailureDeletionOwnershipUnbounded, identity.OrganizationOwnershipUnboundedError{}}} {
		testDeletionFailureCode(t, c.code, c.want)
	}
	for _, err := range []error{identity.ConflictError{}, TypedFeatureFailureError{Code: FeatureFailureAdminDeleteSoleOwner}, TypedFeatureFailureError{Code: FeatureFailureAdminDeleteOwnershipUnbounded}, identity.UnavailableError{}} {
		if mapped := deletionRefusal(err); errors.As(mapped, new(identity.SoleOrganizationOwnerError)) || errors.As(mapped, new(identity.OrganizationOwnershipUnboundedError)) {
			t.Fatal("another refusal mapped to a deletion refusal", err)
		}
	}
}

func testDeletionFailureCode(t *testing.T, code FeatureFailureCode, want error) {
	t.Helper()
	if !code.valid() || !deletionFailureCode(code) || userFailureCode(code) || adminDeleteFailureCode(code) {
		t.Fatal("deletion code has the wrong family", code)
	}
	for _, op := range []identity.FeatureOperation{adminUserDeleteOperation(), adminUserRoleSetOperation(), otpIssuanceOperations[0], scimUserUpdateOperation("identity.scim.user-patch")} {
		if featureFailureCodeAllowed(op, code) {
			t.Fatal("feature operation may journal the deletion sole-owner code", op.OperationID)
		}
	}
	_, confirm, proof := deletionErrorCommand(t)
	request, err := identity.NewDeletionRequestCommand(confirm.Request)
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := identity.NewDeletionConfirmCommand(confirm, proof)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]identity.Command{"request": request, "confirm": confirmation} {
		t.Run(name+"/"+want.Error(), func(t *testing.T) {
			q, err := prepareClaim(c, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			b := confirm.Request.Binding
			if name == "confirm" {
				b = confirm.Binding
			}
			r := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeNotCommitted}
			wire, err := encodeJournalResultFailure(q, r, code, "conflict")
			if err != nil {
				t.Fatal("deletion sole-owner refusal not journaled", err)
			}
			restored, got, err := decodeJournalResultFailure(q, wire, "conflict")
			if err != nil || got != code || restored.Binding != b {
				t.Fatal("deletion sole-owner refusal did not survive the receipt", err)
			}
			if mapped := deletionRefusal(featureFailureError(got)); mapped != want {
				t.Fatal("replayed code did not answer as its identity error", mapped)
			}
			for _, class := range []string{"denied", "dependency-failure", "committed"} {
				if _, err := encodeJournalResultFailure(q, r, code, class); err == nil {
					t.Fatal("sole-owner code escaped the conflict class", class)
				}
			}
			committed := r
			committed.Outcome = identity.CommitOutcomeCommitted
			if validFeatureFailureResult(q, committed, code, "conflict") {
				t.Fatal("sole-owner code accepted on a committed result")
			}
			other := r
			other.Binding.OperationID = "identity.profile.update"
			if validFeatureFailureResult(q, other, code, "conflict") {
				t.Fatal("sole-owner code accepted for another operation")
			}
			service := r
			service.Binding.ActorKind = authorization.SubjectServiceAccount
			if validFeatureFailureResult(q, service, code, "conflict") {
				t.Fatal("deletion code accepted for a service actor")
			}
		})
	}
}
