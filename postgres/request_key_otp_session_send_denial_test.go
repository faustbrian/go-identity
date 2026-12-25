package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func otpSessionSendRequestBinding() RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{
		Scope: RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.otp.send"},
		Feature: FeatureRegistration{
			Contributor: ContributorDescriptor{Owner: "identity/otp/postgres", ContractID: "identity.otp.store", Version: 1},
			Operation:   identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser},
		},
	}
}

// The session OTP send owner's proof denial is definite; helper
// ForbiddenError, wrapped denials and every other failure stay redacted.
func TestOTPSessionSendRequestPreparationKeepsOnlyNativeDenial(t *testing.T) {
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
			t.Fatal("unexpected OTP session send preparation error class", got)
		}
	}
	run(t, otpSessionSendRequestBinding(), nil, identity.ProofDeniedError{}, identity.ProofDeniedError{})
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
		{"wrong contributor", func(b *RequestKeyPreparationBinding) { b.Feature.Contributor.Owner = "identity/otp/other" }, nil, identity.ProofDeniedError{}},
		{"wrong schema", func(b *RequestKeyPreparationBinding) { b.Feature.Operation.SchemaVersion++ }, nil, identity.ProofDeniedError{}},
		{"wrong actor type", func(b *RequestKeyPreparationBinding) { b.Scope.ActorKind = authorization.SubjectServiceAccount }, nil, identity.ProofDeniedError{}},
		{"wrong route", func(b *RequestKeyPreparationBinding) { b.Scope.RouteID = "identity.otp.signin" }, nil, identity.ProofDeniedError{}},
		{"pre-auth send subject", func(b *RequestKeyPreparationBinding) {
			b.Feature.Operation.SchemaID, b.Feature.Operation.SubjectRequirement = "identity-otp-send-preauth", identity.FeatureSubjectAnonymousFlow
		}, nil, identity.ProofDeniedError{}},
		{"wrong method", func(b *RequestKeyPreparationBinding) { b.Scope.Method = "GET" }, nil, identity.ProofDeniedError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := otpSessionSendRequestBinding()
			if tc.change != nil {
				tc.change(&b)
			}
			run(t, b, tc.wire, tc.err, identity.UnavailableError{})
		})
	}
}
