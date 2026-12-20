//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresPairwiseAccountSelectionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthConfidentialOIDCPairwise: true, oauthPairwiseAccountSelection: true})
}

func proveReferencePairwiseAccountSelectionHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string) {
	t.Helper()
	proveReferencePairwiseAccountSelectionProfileHTTPS(t, ctx, c, features, workers, client, base, origin, cookies, csrf, messages, nil)
}

func proveReferencePairwiseAccountSelectionProfileHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string, fresh func(...string) ([]*http.Cookie, string), positive ...*referencePairwiseSelectedAgeFixture) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	admin, err := features.OAuthConfidentialOIDCAdministration()
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallPairwiseSubjectKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := admin.ActivatePairwiseSubjectKey(ctx); err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	first := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	second := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "pairwise-selection-second")
	if first.user == second.user || first.sessionID == second.sessionID {
		t.Fatal("pairwise selection requires distinct actual native humans")
	}
	_, container := openReferenceAccountSetBrowser(t, ctx, &transport, base, origin, c.Session.Native.Validation.Audience, *c.HTTPPreAuth.AccountSetBootstrapKey)
	firstSlot, secondSlot, _ := enrollReferenceAccountSetBrowser(t, ctx, &transport, base, origin, container, first, second)
	registration := c.OAuthConfidentialOIDC.Protocol.ManagedClients.PairwiseRegistrations[0]
	var registered referenceConsentDeleteGrant
	originalSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{
		Label: "pairwise-original-a", Redirect: referenceOIDCRedirect, SubjectRegistration: &registration, InitializeSigning: true,
		KeepLiveGrant: func(grant referenceConsentDeleteGrant) { registered = grant }, ContinueAfterCapture: true,
	})
	// An existing B mapping, not today's derived candidate, is the stable
	// identity that must survive account choice under the original client.
	existingSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, second.cookies, second.csrf, referenceConfidentialOIDCTrial{
		Label: "pairwise-existing-b", Redirect: referenceOIDCRedirect, SubjectRegistration: &registration, ExistingClient: &registered,
	})
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	choice := &referenceOIDCAccountSelectionTrial{cookies: []*http.Cookie{container, firstSlot, secondSlot}, sessionID: second.sessionID, csrf: second.csrf, viewSlot: 2,
		authenticatedAt: referenceOIDCSessionAuthenticationTime(t, ctx, features, second.cookies, attrs.Name, cookies[0].Value)}
	trial := referenceConfidentialOIDCTrial{
		Label: "pairwise-selected-b", Redirect: referenceOIDCRedirect, SubjectRegistration: &registration, ExistingClient: &registered, Prompt: "select_account", AccountSelection: choice,
	}
	if fresh != nil {
		trial.MaxAge = new(uint32(0))
		choice.freshSession = func() ([]*http.Cookie, string) {
			cookies, csrf := fresh("pairwise-selection-second@example.invalid")
			actual := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
			if actual.user != second.user || actual.sessionID == second.sessionID {
				t.Fatal("pairwise fresh selection requires genuine same-account B2")
			}
			return cookies, csrf
		}
	}
	if len(positive) == 1 {
		positive[0].prepareChoice(t, ctx, c, &trial, choice, string(first.user), string(second.user))
	}
	selectedSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, trial)
	if selectedSubject == originalSubject || selectedSubject != existingSubject {
		t.Fatal("actual selected B did not retain its existing registered-sector identity")
	}
}
