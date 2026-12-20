//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

type referenceOIDCAccountSelectionPolicy struct{ base authorization.Service }

func (p referenceOIDCAccountSelectionPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == authorization.TenantID(otpTenant) && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" {
		switch r.Action {
		case "identity.session.container-enroll", "identity.session.select-active", "identity.session.container-enroll.recover", "identity.session.select-active.recover", "identity.oauth-server.continue", "identity.oauth-server.continue.recover":
			if r.Resource.Type == "identity.user" && r.Resource.ID != "" || r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return p.base.Decide(ctx, c)
}

type referenceOIDCAccountSelectionTrial struct {
	cookies               []*http.Cookie
	sessionID, csrf       string
	viewSlot              uint8
	authenticatedAt       time.Time
	freshSession          func() ([]*http.Cookie, string)
	expireInProtectedWork func(func())
}

func referenceOIDCSelectionSlot(trial *referenceOIDCAccountSelectionTrial) *uint8 {
	if trial == nil {
		return nil
	}
	return &trial.viewSlot
}
func referenceOIDCSelectionID(trial *referenceOIDCAccountSelectionTrial) string {
	if trial == nil {
		return ""
	}
	return trial.sessionID
}

func TestReferencePostgresManagedPublicOIDCAccountSelectionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDCAccountSelection: true})
}

func proveReferencePublicOIDCAccountSelectionHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	first := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	second := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "oidc-selected-second")
	if first.user == second.user || first.sessionID == second.sessionID || first.csrf == second.csrf {
		t.Fatal("selection requires independently authenticated actual users")
	}
	_, container := openReferenceAccountSetBrowser(t, ctx, &transport, base, origin, c.Session.Native.Validation.Audience, *c.HTTPPreAuth.AccountSetBootstrapKey)
	firstSlot, secondSlot, _ := enrollReferenceAccountSetBrowser(t, ctx, &transport, base, origin, container, first, second)
	// Retain the existing ordinary journey on this same selected composition.
	originalSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: "selection-original-a", Redirect: referenceOIDCRedirect, Public: true, InitializeSigning: true})
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	choice := &referenceOIDCAccountSelectionTrial{cookies: []*http.Cookie{container, firstSlot, secondSlot}, sessionID: second.sessionID, csrf: second.csrf, viewSlot: 2,
		authenticatedAt: referenceOIDCSessionAuthenticationTime(t, ctx, features, second.cookies, attrs.Name, cookies[0].Value)}
	selectedSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: "selection-actual-b", Redirect: referenceOIDCRedirect, Public: true, Prompt: "select_account", AccountSelection: choice})
	if selectedSubject == originalSubject {
		t.Fatal("actual selected B retained original A's signed subject")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range append(append([]*http.Cookie{}, cookies...), choice.cookies...) {
		request.AddCookie(cookie)
	}
	response, err := transport.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	var got sessionhttp.GetResponse
	if readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || json.Unmarshal(wire, &got) != nil || !got.Authenticated || got.Principal == nil || got.Principal.UserID != second.user || got.Session == nil || got.Session.ID != second.sessionID {
		t.Fatal("OAuth did not commit actual native active selection B without replacing member credentials")
	}
	// The unchanged ordinary cookie still names A when no container is selected.
	if len(cookies) != 1 || cookies[0].Name != attrs.Name {
		t.Fatal("selection changed original ordinary browser custody")
	}
}
