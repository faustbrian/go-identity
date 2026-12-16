package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func oauthManagedRequestBinding(operation string) RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{
			TenantID: "tenant", ActorID: "manager", ActorKind: authorization.SubjectUser,
			Method: "POST", RouteID: operation,
		},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1},
			Operation: identity.FeatureOperation{
				Owner: "oauth-server", OperationID: operation, SchemaID: operation + ".public-password-v1",
				SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
			},
		},
	}
}

func TestOAuthManagedRequestPreparationKeepsOnlySelectedNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected managed-client preparation error class", got)
		}
	}
	for _, action := range []string{"identity.oauth-server.client-delete", "identity.oauth-server.client-update"} {
		t.Run(action, func(t *testing.T) {
			run(t, oauthManagedRequestBinding(action), nil, identity.ForbiddenError{}, identity.ForbiddenError{})
		})
	}
	const action = "identity.oauth-server.client-delete"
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
		{"create", func(b *RequestKeyPreparationBinding) {
			*b = oauthManagedRequestBinding("identity.oauth-server.client-create")
		}, nil, identity.ForbiddenError{}},
		{"rotate", func(b *RequestKeyPreparationBinding) {
			*b = oauthManagedRequestBinding("identity.oauth-server.client-rotate-secret")
		}, nil, identity.ForbiddenError{}},
		{"wrong contributor", func(b *RequestKeyPreparationBinding) { b.Feature.Contributor.ContractID = "different-contract" }, nil, identity.ForbiddenError{}},
		{"wrong schema", func(b *RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ }, nil, identity.ForbiddenError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ForbiddenError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.oauth-server.client-read" }, nil, identity.ForbiddenError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ForbiddenError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := oauthManagedRequestBinding(action)
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
