package oauthhttp

import (
	"encoding/json"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

func w3bDescription(t *testing.T, w *identityhttp.WireOperation) string {
	t.Helper()
	var definition struct{ Description string }
	if err := json.Unmarshal(w.Definition, &definition); err != nil {
		t.Fatal(err)
	}
	return definition.Description
}

// Each selected variant describes its own contract, and the unselected
// variant keeps the default description.
func TestW3bWireDescribesEachSelectedVariant(t *testing.T) {
	details := &oauth.OAuth2UserInfoDetails{}
	if got := w3bDescription(t, wireOperation(Config{OAuth2: details}, true)); !strings.HasPrefix(got, "Explicitly configured generic OAuth2 code/query/S256 callback.") {
		t.Fatal("OAuth2 callback description", got)
	}
	if got := w3bDescription(t, wireOperation(Config{}, true)); strings.Contains(got, "generic OAuth2") {
		t.Fatal("OIDC callback described as OAuth2", got)
	}
	if got := w3bDescription(t, wireSigninStart(SigninStartConfig{OAuth2: details})); !strings.HasPrefix(got, "Explicit existing-account generic OAuth2 code/query/S256 initiation.") {
		t.Fatal("OAuth2 signin-start description", got)
	}
	if got := w3bDescription(t, wireSigninStart(SigninStartConfig{})); strings.Contains(got, "generic OAuth2") {
		t.Fatal("OIDC signin-start described as OAuth2", got)
	}
	both := string(wireSigninStart(SigninStartConfig{PopupMode: true, TokenMode: true}).Definition)
	popup := string(wireSigninStart(SigninStartConfig{PopupMode: true}).Definition)
	if !strings.Contains(both, `"enum":["token","popup"]`) || strings.Contains(popup, `"enum":["token","popup"]`) || !strings.Contains(popup, `"const":"popup"`) {
		t.Fatal("popup and token modes were not both offered only when both are selected")
	}
	for name, pair := range map[string][2]*identityhttp.WireOperation{
		"signin-token":   {wireSigninToken(SigninTokenConfig{MFA: true}), wireSigninToken(SigninTokenConfig{})},
		"popup-complete": {wirePopupComplete(PopupCompleteConfig{MFA: true}), wirePopupComplete(PopupCompleteConfig{})},
	} {
		selected, plain := string(pair[0].Definition), string(pair[1].Definition)
		if !strings.Contains(selected, "X-MFA-Token") || !strings.Contains(selected, `"const":"mfa_required"`) || strings.Contains(plain, "X-MFA-Token") || strings.Contains(plain, "mfa_required") {
			t.Fatal(name, "the MFA continuation was not documented only when selected")
		}
	}
	if got := w3bDescription(t, wirePopupComplete(PopupCompleteConfig{MFA: true})); !strings.Contains(got, "An MFA-enrolled user's commit is 200 mfa_required") {
		t.Fatal("popup-complete MFA description", got)
	}
	link := &w3bUncomparableLink{}
	if got := w3bDescription(t, wireFormPostCallback(FormPostCallbackConfig{Link: link})); !strings.Contains(got, "explicit account links only; signin transactions are a definite 403") || strings.Contains(got, "existing-account signin only") {
		t.Fatal("link-only form_post description", got)
	}
	if got := w3bDescription(t, wireFormPostCallback(FormPostCallbackConfig{Link: link, Complete: w3bFormPostComplete{}})); !strings.Contains(got, "existing-account signin only") || !strings.Contains(got, "Explicit links:") {
		t.Fatal("signin and link form_post description", got)
	}
}
