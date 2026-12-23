package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func mfaFactorRequestBinding(operation, schema string) RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: operation},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
			Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		},
	}
}

// The keyed MFA factor update and disable owner's proof denial is definite;
// helper ForbiddenError, wrapped denials and every other failure stay redacted.
func TestMFAFactorRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected MFA factor preparation error class", got)
		}
	}
	for _, op := range []struct{ operation, schema string }{{"identity.mfa.factor-update", "mfa-factor-update"}, {"identity.mfa.disable", "mfa-disable"}} {
		t.Run(op.operation, func(t *testing.T) {
			binding := func() RequestKeyPreparationBinding { return mfaFactorRequestBinding(op.operation, op.schema) }
			run(t, binding(), nil, identity.ProofDeniedError{}, identity.ProofDeniedError{})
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
				{"crossed route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.mfa.totp-verify" }, nil, identity.ProofDeniedError{}},
				{"other MFA operation", func(b *RequestKeyPreparationBinding) {
					b.Feature.Operation.OperationID, b.Scope.RouteID = "identity.mfa.recovery-regenerate", "identity.mfa.recovery-regenerate"
				}, nil, identity.ProofDeniedError{}},
				{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ProofDeniedError{}},
				{"operation on the other route", func(b *RequestKeyPreparationBinding) {
					b.Scope.RouteID = map[string]string{"identity.mfa.factor-update": "identity.mfa.disable", "identity.mfa.disable": "identity.mfa.factor-update"}[b.Scope.RouteID]
				}, nil, identity.ProofDeniedError{}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					b := binding()
					if tc.change != nil {
						tc.change(&b)
					}
					run(t, b, tc.wire, tc.err, identity.UnavailableError{})
				})
			}
		})
	}
}
