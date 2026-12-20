//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresPublicOIDCSelectedFreshZeroHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDCSelectedFreshZero: true})
}

func proveReferencePublicOIDCSelectedFreshZeroHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	first := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	const selectedProfile = "oidc-fresh-selected-second"
	second := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, selectedProfile)
	if first.user == second.user || first.sessionID == second.sessionID || first.csrf == second.csrf {
		t.Fatal("selected freshness requires distinct genuine enrolled accounts")
	}
	_, container := openReferenceAccountSetBrowser(t, ctx, &transport, base, origin, c.Session.Native.Validation.Audience, *c.HTTPPreAuth.AccountSetBootstrapKey)
	firstSlot, secondSlot, _ := enrollReferenceAccountSetBrowser(t, ctx, &transport, base, origin, container, first, second)
	originalSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: "fresh-selection-original-a", Redirect: referenceOIDCRedirect, Public: true, InitializeSigning: true})
	choice := &referenceOIDCAccountSelectionTrial{cookies: []*http.Cookie{container, firstSlot, secondSlot}, sessionID: second.sessionID, csrf: second.csrf, viewSlot: 2,
		freshSession: func() ([]*http.Cookie, string) {
			cookies, csrf := fresh(selectedProfile + "@example.invalid")
			actual := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
			if actual.user != second.user || actual.sessionID == second.sessionID || actual.csrf == second.csrf {
				t.Fatal("actual selected B2 did not genuinely reauthenticate the same B account")
			}
			return cookies, csrf
		}}
	selectedSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: "fresh-selection-actual-b2", Redirect: referenceOIDCRedirect, Public: true, Prompt: "select_account", MaxAge: new(uint32(0)), AccountSelection: choice})
	if selectedSubject == originalSubject {
		t.Fatal("fresh selected B2 inherited original A's signed subject")
	}
}
