package mfapostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

type securityKeyActivationUnitPrimary struct{}

func (securityKeyActivationUnitPrimary) Command(identity.CommandBinding, []identity.FeatureField) (identity.Command, error) {
	return identity.Command{}, identity.ForbiddenError{}
}
func (securityKeyActivationUnitPrimary) Admit(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error {
	return identity.ForbiddenError{}
}
func (securityKeyActivationUnitPrimary) Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error {
	return identity.ForbiddenError{}
}

func TestSecurityKeyActivationZeroCannotMutateOrReveal(t *testing.T) {
	for _, write := range []*SecurityKeyActivationWrite{nil, {}} {
		if fields, err := write.Fields(); err == nil || fields != nil {
			t.Fatal("zero activation manufactured command custody")
		}
		if _, err := write.Lifecycle(); err == nil {
			t.Fatal("zero activation exposed a lifecycle")
		}
		if err := write.Validate(identity.Command{}, kernel.CommandPlan{}); err == nil {
			t.Fatal("zero activation admitted command")
		}
		if err := write.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("zero activation mutated storage")
		}
		if err := write.Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("zero activation granted final check")
		}
		if status, err := write.Recover(t.Context(), kernel.RecoveryWork{}, nil); err == nil || status != kernel.RecoveryUnknown {
			t.Fatal("zero activation certified recovery")
		}
		if credential, err := write.Result(identity.CommandResult{}); err == nil || credential.ID != nil {
			t.Fatal("zero activation exposed a credential")
		}
	}
	if write, err := NewSecurityKeyActivationWrite(&webauthnpg.Store{}, webauthn.RegistrationTransition{}, SecurityKeyActivationPreparation{}, nil); err == nil || write != nil {
		t.Fatal("activation without an original session primary was created")
	}
	for _, store := range []*webauthnpg.Store{nil, {}} {
		if write, err := NewSecurityKeyActivationWrite(store, webauthn.RegistrationTransition{}, SecurityKeyActivationPreparation{}, &securityKeyActivationUnitPrimary{}); err == nil || write != nil {
			t.Fatal("missing native owners or transition created an activation")
		}
	}
}
