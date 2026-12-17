package reference

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestAdminMFAResetRequiresLiveSelectedGraph(t *testing.T) {
	var unavailable identity.UnavailableError
	for _, features := range []FeatureSet{{}, {state: &storeState{closed: true}}, {state: &storeState{features: &featureState{composed: true}}}} {
		service, err := features.AdminMFAReset()
		if service != nil || !errors.As(err, &unavailable) {
			t.Fatal("unselected or closed graph exposed administrative reset", err)
		}
	}
	for _, service := range []*AdminMFAResetService{nil, {}, {state: &storeState{closed: true}}} {
		approval, err := service.Capture(context.Background(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFAResetIntent{})
		if approval.ID() != "" || !errors.As(err, &unavailable) {
			t.Fatal("unavailable graph returned an approval", err)
		}
		result, err := service.Execute(context.Background(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFAResetIntent{}, mfa.AdminMFAResetApprovalReference{}, kernel.AdminMFAResetRecoveryChannel{})
		if result != (mfa.AdminMFAResetResult{}) || !errors.As(err, &unavailable) {
			t.Fatal("unavailable graph executed reset", err)
		}
		result, err = service.Recover(context.Background(), identity.RecoveryQuery{}, authorization.DecisionContext{})
		if result != (mfa.AdminMFAResetResult{}) || !errors.As(err, &unavailable) {
			t.Fatal("unavailable graph returned reset history", err)
		}
	}
}
