package oauthhttp_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
)

func TestSigninFeatureAdvertisesOnlySelectedExecutableRoutes(t *testing.T) {
	start, native, _, device, _ := signinStartFixture(t)
	callback, _, _, _, _, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	callback.Rate = start.Rate
	for _, enabled := range []bool{false, true} {
		c := oauthhttp.FeatureConfig{Callback: &callback}
		if enabled {
			c.SigninStart = &start
		} else {
			legacy := callback
			legacy.Signin = nil
			c.Callback = &legacy
		}
		feature, err := oauthhttp.NewFeature(c)
		if err != nil {
			t.Fatal(err)
		}
		h, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Selected social authentication", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		if err := json.Unmarshal(document.JSON(), &wire); err != nil {
			t.Fatal(err)
		}
		_, advertised := wire.Paths["/v1/oauth/signin-start"]["post"]
		if advertised != enabled {
			t.Fatal("signin capability advertisement did not match selection")
		}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, signinStartRequest(signinStartBody, device))
		if enabled {
			if response.Code != 200 || native.calls != 1 {
				t.Fatal("selected public route did not reach actual configured native boundary", response.Code)
			}
		} else if response.Code != 404 || native.calls != 0 {
			t.Fatal("unselected public signin route was executable", response.Code)
		}
	}
}

// The redirect and form-post callback wires describe the OAuth MFA handoff
// outcome exactly when MFAHandoff is selected.
func TestCallbackWiresDescribeTheMFAHandoffOnlyWhenSelected(t *testing.T) {
	wire := func(t *testing.T, c oauthhttp.FeatureConfig, operation string) string {
		t.Helper()
		feature, err := oauthhttp.NewFeature(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range feature.Operations() {
			if op.Record.OperationID == operation {
				return string(op.Wire.Definition)
			}
		}
		t.Fatal("operation missing", operation)
		return ""
	}
	for _, selected := range []bool{false, true} {
		start, _, _, _, _ := signinStartFixture(t)
		callback, _, _, _, _, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
		callback.Rate = start.Rate
		callback.Signin.MFAHandoff = selected
		redirect := wire(t, oauthhttp.FeatureConfig{SigninStart: &start, Callback: &callback}, "identity.oauth.callback")
		formConfig, _ := formPostFeatureFixture(t)
		formConfig.FormPostCallback.MFAHandoff = selected
		form := wire(t, formConfig, "identity.oauth.callback-form-post")
		for name, text := range map[string]string{"redirect": redirect, "form_post": form} {
			described := strings.Contains(text, "status=mfa_required") && strings.Contains(text, oauthhttp.MFAHandoffCookie) && strings.Contains(text, "replayed=true") && strings.Contains(text, "omitting token")
			if described != selected {
				t.Fatal("callback wire MFA handoff description", name, selected)
			}
		}
	}
}
