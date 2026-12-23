package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func anonymousDeletionRequestBinding() RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.anonymous.delete"},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "identity/anonymous/postgres", ContractID: "identity.anonymous", Version: 1},
			Operation:   identity.FeatureOperation{Owner: "identity/anonymous", OperationID: "identity.anonymous.delete", SchemaID: "identity.anonymous.delete.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		},
	}
}

// The keyed anonymous self-deletion owner's proof denial is definite; helper
// ForbiddenError, wrapped denials and every other failure stay redacted.
func TestAnonymousDeletionRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
	intent, err := identity.NewRequestIntent(nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, b RequestKeyPreparationBinding, ciphertext []byte, callbackErr, want error) {
		t.Helper()
		p := &requestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
			return ciphertext, callbackErr
		}}
		wire, got := generateRequestPreparation(t.Context(), p, b, intent)
		if wire != nil || got != want {
			t.Fatal("unexpected anonymous deletion preparation error class", got)
		}
	}
	run(t, anonymousDeletionRequestBinding(), nil, identity.ProofDeniedError{}, identity.ProofDeniedError{})
	for _, tc := range []struct {
		name   string
		change func(*RequestKeyPreparationBinding)
		wire   []byte
		err    error
	}{
		{"unavailable", nil, nil, identity.UnavailableError{}},
		{"private", nil, nil, errors.New("private diagnostic")},
		{"helper forbidden", nil, nil, identity.ForbiddenError{}},
		{"wrapped denial", nil, nil, fmt.Errorf("private diagnostic: %w", identity.ProofDeniedError{})},
		{"contradictory output", nil, []byte{1}, identity.ProofDeniedError{}},
		{"wrong contributor", func(b *RequestKeyPreparationBinding) { b.Feature.Contributor.Owner = "identity/anonymous/other" }, nil, identity.ProofDeniedError{}},
		{"wrong schema", func(b *RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ }, nil, identity.ProofDeniedError{}},
		{"upgrade operation on delete route", func(b *RequestKeyPreparationBinding) {
			b.Feature.Operation = identity.FeatureOperation{Owner: "identity/anonymous", OperationID: "identity.anonymous.upgrade", SchemaID: "identity.anonymous.upgrade.prepare.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}
		}, nil, identity.ProofDeniedError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ProofDeniedError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.anonymous.signin" }, nil, identity.ProofDeniedError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ProofDeniedError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := anonymousDeletionRequestBinding()
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
