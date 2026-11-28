package reference

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

func TestImpersonationTypedHandlesRequireSelectedOwner(t *testing.T) {
	ctx := context.Background()
	var svc *ImpersonationService
	if _, _, err := svc.RequestGrant(ctx, impersonationpg.KeyedRequestInput{}); !isImpersonationUnavailable(err) {
		t.Fatalf("zero RequestGrant handle: %v", err)
	}
	if _, _, err := svc.ExecuteRevoke(ctx, impersonationpg.PreparedCommand{}); !isImpersonationUnavailable(err) {
		t.Fatalf("zero ExecuteRevoke handle: %v", err)
	}
	if _, _, err := svc.ExecuteTypedStop(ctx, impersonationpg.PreparedStop{}, impersonationpg.Authentication{}); !isImpersonationUnavailable(err) {
		t.Fatalf("zero ExecuteTypedStop handle: %v", err)
	}
}

func isImpersonationUnavailable(err error) bool {
	var unavailable identity.UnavailableError
	return errors.As(err, &unavailable)
}

func TestImpersonationTypedCustodySelection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*StoreConfiguration)
		wantError bool
	}{
		{name: "Go only", configure: func(*StoreConfiguration) {}},
		{name: "shared HTTP owner", configure: func(c *StoreConfiguration) {
			c.Impersonation.Typed.KeyedRequest = nil
			c.HTTPImpersonationRequest = &HTTPImpersonationRequestConfiguration{}
		}},
		{name: "duplicate Request", wantError: true, configure: func(c *StoreConfiguration) {
			c.HTTPImpersonationRequest = &HTTPImpersonationRequestConfiguration{}
		}},
		{name: "duplicate Approval", wantError: true, configure: func(c *StoreConfiguration) {
			c.HTTPImpersonationApproval = &HTTPImpersonationApprovalConfiguration{}
		}},
		{name: "duplicate Start", wantError: true, configure: func(c *StoreConfiguration) {
			c.HTTPImpersonation = &HTTPImpersonationConfiguration{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := StoreConfiguration{
				OTP: &OTPSendConfiguration{}, Delivery: &DeliveryConfiguration{}, Session: &SessionConfiguration{},
				PasswordSignin: &PasswordSigninConfiguration{
					Native: passwordpg.SigninConfig{Transport: password.CookieSignin},
					TOTP:   &PasswordTOTPConfiguration{},
				},
				HTTPRate: &HTTPRateConfiguration{},
				Impersonation: &ImpersonationConfiguration{Typed: &ImpersonationTypedConfiguration{
					KeyedStart:    &impersonationpg.KeyedStartCustody{},
					KeyedRequest:  &impersonationpg.KeyedRequestCustody{},
					KeyedApproval: &impersonationpg.KeyedApprovalCustody{},
				}},
			}
			tc.configure(&c)
			if err := validateImpersonationSelection(c); (err != nil) != tc.wantError {
				t.Fatalf("validateImpersonationSelection error = %v; want error %v", err, tc.wantError)
			}
		})
	}
}
