package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func mfaSecurityKeyOptionsRequestBinding() RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.mfa.security-key-register-options"},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
			Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-register-options", SchemaID: "mfa-security-key-register-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		},
	}
}

// The keyed MFA security-key options owner's proof denial is definite; helper
// ForbiddenError, wrapped denials and every other failure stay redacted.
func TestMFASecurityKeyOptionsRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected MFA security-key options preparation error class", got)
		}
	}
	run(t, mfaSecurityKeyOptionsRequestBinding(), nil, identity.ProofDeniedError{}, identity.ProofDeniedError{})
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
		{"wrong contributor", func(b *RequestKeyPreparationBinding) { b.Feature.Contributor.Owner = "identity/mfa/other" }, nil, identity.ProofDeniedError{}},
		{"wrong schema", func(b *RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ }, nil, identity.ProofDeniedError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ProofDeniedError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.mfa.factor-update" }, nil, identity.ProofDeniedError{}},
		{"verify operation on options route", func(b *RequestKeyPreparationBinding) {
			b.Feature.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-register-verify", SchemaID: "mfa-security-key-register-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
		}, nil, identity.ProofDeniedError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ProofDeniedError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := mfaSecurityKeyOptionsRequestBinding()
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
