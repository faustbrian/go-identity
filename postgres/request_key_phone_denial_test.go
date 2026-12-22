package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func phoneRequestBinding(operation, schema string) RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: operation},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1},
			Operation:   identity.FeatureOperation{Owner: "identity/phone", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		},
	}
}

// The keyed phone-change send and update owners' proof denial is definite;
// helper ForbiddenError, wrapped denials, other phone operations and every
// other failure stay redacted as unavailable.
func TestPhoneRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected phone preparation error class", got)
		}
	}
	selected := [][2]string{
		{"identity.phone.send-verification", "identity.phone.send-verification.change.native-v1"},
		{"identity.phone.update", "identity.phone.update.native-v1"},
	}
	for _, s := range selected {
		run(t, phoneRequestBinding(s[0], s[1]), nil, identity.ProofDeniedError{}, identity.ProofDeniedError{})
	}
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
		{"enrollment send", func(b *RequestKeyPreparationBinding) {
			*b = phoneRequestBinding("identity.phone.send-verification", "identity.phone.send-verification.native-v1")
		}, nil, identity.ProofDeniedError{}},
		{"removal", func(b *RequestKeyPreparationBinding) {
			*b = phoneRequestBinding("identity.phone.remove", "identity.phone.remove.native-v1")
		}, nil, identity.ProofDeniedError{}},
		{"wrong contributor", func(b *RequestKeyPreparationBinding) { b.Feature.Contributor.Owner = "identity/phone/other" }, nil, identity.ProofDeniedError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ProofDeniedError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.phone.update" }, nil, identity.ProofDeniedError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ProofDeniedError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := phoneRequestBinding(selected[0][0], selected[0][1])
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
