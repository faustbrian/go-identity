package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func passwordChangeRequestBinding() RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.password.change"},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
			Operation:   identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.change", SchemaID: "password-change", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		},
	}
}

// A stale, consumed or foreign password-change proof is the owner's exact
// denial and must stay a denial; every other preparation failure stays redacted.
func TestPasswordChangeRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected password-change preparation error class", got)
		}
	}
	run(t, passwordChangeRequestBinding(), nil, identity.ForbiddenError{}, identity.ForbiddenError{})
	for _, tc := range []struct {
		name   string
		change func(*RequestKeyPreparationBinding)
		wire   []byte
		err    error
	}{
		{"unavailable", nil, nil, identity.UnavailableError{}},
		{"private", nil, nil, errors.New("private diagnostic")},
		{"wrapped denial", nil, nil, fmt.Errorf("private diagnostic: %w", identity.ForbiddenError{})},
		{"contradictory output", nil, []byte{1}, identity.ForbiddenError{}},
		{"wrong contributor", func(b *RequestKeyPreparationBinding) { b.Feature.Contributor.Owner = "identity/password/other" }, nil, identity.ForbiddenError{}},
		{"wrong schema", func(b *RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ }, nil, identity.ForbiddenError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ForbiddenError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.password.set" }, nil, identity.ForbiddenError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ForbiddenError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := passwordChangeRequestBinding()
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
