package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type signinPolicyProbe struct{ called bool }

func (p *signinPolicyProbe) CheckPasswordSignin(context.Context, PasswordSigninPolicyWork, identity.TenantID, identity.UserID) error {
	p.called = true
	return nil
}

func TestPasswordSigninPolicyRejectsUnownedInvocation(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		policy := &signinPolicyProbe{}
		service := &SigninService{c: SigninConfig{SigninPolicy: policy}}
		if service.RequireSigninPolicy(ctx, kernel.Work{}, &signinPhase{}, identity.Command{}, "AAAAAAAAAAAAAAAAAAAAAg") == nil {
			t.Fatal("policy admitted an unowned invocation")
		}
		if policy.called {
			t.Fatal("policy received an unowned transaction")
		}
	}
	var missing *SigninService
	if missing.RequireSigninPolicy(context.Background(), kernel.Work{}, &signinPhase{}, identity.Command{}, "AAAAAAAAAAAAAAAAAAAAAg") == nil {
		t.Fatal("absent service admitted policy check")
	}
}

func TestPasswordSigninPolicyOmissionPreservesLegacy(t *testing.T) {
	service := &SigninService{}
	if err := service.RequireSigninPolicy(context.Background(), kernel.Work{}, &signinPhase{}, identity.Command{}, "AAAAAAAAAAAAAAAAAAAAAg"); err != nil {
		t.Fatal("omitted policy changed legacy execution", err)
	}
}

func TestPasswordSigninPolicyRejectsTypedNil(t *testing.T) {
	var policy *signinPolicyProbe
	service := &SigninService{c: SigninConfig{SigninPolicy: policy}}
	if service.RequireSigninPolicy(context.Background(), kernel.Work{}, &signinPhase{}, identity.Command{}, "AAAAAAAAAAAAAAAAAAAAAg") == nil {
		t.Fatal("typed-nil policy treated as absent")
	}
}
