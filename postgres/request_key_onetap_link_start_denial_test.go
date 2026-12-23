package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func oneTapLinkStartRequestBinding() RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope:   RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.oauth.onetap-start"},
		Feature: FeatureRegistration{Contributor: oneTapStartDescriptor(), Operation: OneTapLinkStartOperation()},
	}
}

// The signed-in One Tap link start owner's denial is definite; the anonymous
// start, helper ForbiddenError, wrapped denials and every other failure stay
// redacted.
func TestOneTapLinkStartRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected One Tap link start preparation error class", got)
		}
	}
	run(t, oneTapLinkStartRequestBinding(), nil, identity.ProofDeniedError{}, identity.ProofDeniedError{})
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
		{"anonymous start", func(b *RequestKeyPreparationBinding) {
			b.Scope.ActorKind, b.Feature.Operation = authorization.SubjectServiceAccount, OneTapStartOperation()
		}, nil, identity.ProofDeniedError{}},
		{"anonymous schema", func(b *RequestKeyPreparationBinding) { b.Feature.Operation = OneTapStartOperation() }, nil, identity.ProofDeniedError{}},
		{"wrong contributor", func(b *RequestKeyPreparationBinding) {
			b.Feature.Contributor.ContractID = "identity.oauth.onetap-completion"
		}, nil, identity.ProofDeniedError{}},
		{"wrong schema version", func(b *RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ }, nil, identity.ProofDeniedError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ProofDeniedError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.oauth.onetap-callback" }, nil, identity.ProofDeniedError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ProofDeniedError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := oneTapLinkStartRequestBinding()
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
