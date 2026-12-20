package oauthhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
)

func TestAssertionOneTapHTTPRetainsBrowserAdmissionAndCredentialCustody(t *testing.T) {
	//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
	legacy, _, rate, request, device := oneTapCallbackHTTPFixture(t)
	legacy.Provider.ID, legacy.Provider.Issuer, legacy.Provider.GoogleAccounts = "test-issuer", "https://issuer.example", false
	if _, err := oauthhttp.NewOneTapCallbackHandler(legacy); err == nil {
		t.Fatal("legacy Google HTTP constructor admitted a generic issuer")
	}
	calls := 0
	var borrowed []byte
	config := oauthhttp.OneTapAssertionCallbackConfig{Network: legacy.Network, Provider: legacy.Provider, Rate: legacy.Rate, Cookie: legacy.Cookie, FlowCookie: legacy.FlowCookie, Device: legacy.Device, CSRFCookie: legacy.CSRFCookie, Origin: legacy.Origin, TenantID: legacy.TenantID, Audience: legacy.Audience, Now: legacy.Now, MaximumDuration: legacy.MaximumDuration,
		Complete: func(ctx context.Context, in oauthhttp.OneTapAssertionHTTPInput) (oauthhttp.OneTapCallbackHTTPResult, error) {
			calls++
			if _, ok := ctx.Deadline(); !ok || in.Callback.Origin != string(legacy.Origin) || in.Device != device.DeviceID() || len(in.Callback.Assertion.IDToken) == 0 {
				t.Fatal("generic transport lost bounded original context")
			}
			borrowed = in.Callback.Assertion.IDToken
			return oauthhttp.OneTapCallbackHTTPResult{}, identity.ForbiddenError{}
		}}
	handler, err := oauthhttp.NewAssertionOneTapCallbackHandler(config)
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, request)
	if out.Code != http.StatusForbidden || calls != 1 || len(rate.requests) != 1 {
		t.Fatal("generic callback did not reach exactly one admitted native attempt", out.Code)
	}
	requireNoSigninCredentials(t, out)
	for _, value := range borrowed {
		if value != 0 {
			t.Fatal("generic borrowed assertion survived handler exit")
		}
	}
}
