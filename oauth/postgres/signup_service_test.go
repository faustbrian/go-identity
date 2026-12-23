package postgres

import (
	"context"
	"errors"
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

func TestSignupStartRefusesTokenMode(t *testing.T) {
	p := signinOutputFixture(t)
	service := &SignupService{complete: &SigninCompletionService{start: p.service}}
	r := p.request
	r.TokenMode = true
	var invalid identity.InvalidInputError
	if result, err := service.SignupStart(context.Background(), r); !errors.As(err, &invalid) || result.TransactionID != "" {
		t.Fatal("signup issued direct-token state", err)
	}
}
