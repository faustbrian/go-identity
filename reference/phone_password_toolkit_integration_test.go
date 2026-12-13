//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestReferencePostgresPhonePasswordSigninToolkit(t *testing.T) {
	binary := os.Getenv("IDENTITYTEST_REFERENCE_PHONE_PASSWORD_LOGIN_BINARY")
	if binary == "" {
		t.Skip("no isolated phone password toolkit selected")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phonePasswordToolkit: binary,
	}, true)
}

func proveReferencePhonePasswordToolkit(t *testing.T, ctx context.Context, binary string, server *httptest.Server, callback string, cookie http.Cookie, user identity.UserID) {
	t.Helper()
	fixture := makeExternalPasswordSessionFixture(t, server)
	input := struct {
		Origin, Certificate, PhoneNumber, Password, CallbackURL, CookieName string
		TenantID, UserID                                                    string
		SameSite                                                            int
	}{
		Origin: fixture.Origin, Certificate: fixture.Certificate, PhoneNumber: "+12025550123",
		Password: fixture.Password, CallbackURL: callback, CookieName: cookie.Name,
		TenantID: otpTenant, UserID: string(user), SameSite: int(cookie.SameSite),
	}
	runExternalAdminConsumer(t, ctx, binary, input, "TestReferencePhonePasswordLoginLoopback",
		"IDENTITYTEST_REFERENCE_PHONE_PASSWORD_LOGIN_STDIN", "identitytest phone password login verified", "reference_phone_password_login_test.go:")
}
