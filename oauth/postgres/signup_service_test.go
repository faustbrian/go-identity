package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

func TestSignupServiceRejectsMissingNativeOwners(t *testing.T) {
	if service, err := NewSignupService(nil, SignupServiceConfig{}); err == nil || service != nil {
		t.Fatal("missing native owners enabled signup")
	}
	var service *SignupService
	if result, err := service.SignupStart(context.Background(), oauth.SigninStartRequest{}); err == nil || result.TransactionID != "" {
		t.Fatal("nil signup owner issued state")
	}
	if result, err := service.Callback(context.Background(), oauth.SigninCallbackRequest{}); err == nil || result.Session.CommitOutcome != identity.CommitOutcomeInvalid {
		t.Fatal("nil signup owner returned identity")
	}
}
