//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresPublicOIDCSelectedPositiveAgeHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDCSelectedPositiveAge: true})
}

func proveReferencePublicOIDCSelectedPositiveAgeHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	first := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	const selectedProfile = "oidc-positive-selected-second"
	second := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, selectedProfile)
	if first.user == second.user || first.sessionID == second.sessionID {
		t.Fatal("positive age requires genuinely distinct selected account")
	}
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	authenticatedAt := referenceOIDCSessionAuthenticationTime(t, ctx, features, second.cookies, attrs.Name, cookies[0].Value)
	originalSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: "positive-original-a", Redirect: referenceOIDCRedirect, Public: true, InitializeSigning: true})
	var selectedSubject string
	_, container := openReferenceAccountSetBrowser(t, ctx, &transport, base, origin, c.Session.Native.Validation.Audience, *c.HTTPPreAuth.AccountSetBootstrapKey)
	firstSlot, secondSlot, containerID := enrollReferenceAccountSetBrowser(t, ctx, &transport, base, origin, container, first, second)
	for _, expired := range []bool{false, true} {
		choice := &referenceOIDCAccountSelectionTrial{cookies: []*http.Cookie{container, firstSlot, secondSlot}, sessionID: second.sessionID, csrf: second.csrf, viewSlot: 2, authenticatedAt: authenticatedAt}
		age, label := uint32(300), "positive-current-b"
		freshCalls := 0
		if expired {
			age, label = 2, "positive-expired-b"
			timer := time.NewTimer(time.Until(authenticatedAt.Add(2 * time.Second)))
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				t.Fatal(ctx.Err())
			}
			choice.freshSession = func() ([]*http.Cookie, string) {
				freshCalls++
				cookies, csrf := fresh(selectedProfile + "@example.invalid")
				observed := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
				if observed.user != second.user || observed.sessionID == second.sessionID {
					t.Fatal("fresh selected proof did not reauthenticate actual B")
				}
				return cookies, csrf
			}
		}
		subject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, &transport, origin, cookies, csrf, referenceConfidentialOIDCTrial{Label: label, Redirect: referenceOIDCRedirect, Public: true, Prompt: "select_account", MaxAge: &age, AccountSelection: choice})
		if subject == originalSubject || expired && (freshCalls != 1 || subject != selectedSubject) || !expired && freshCalls != 0 {
			t.Fatal("selected age changed account or required an unnecessary fresh step")
		}
		selectedSubject = subject
		if !expired {
			// Use the existing actual protected switch back to A, rather than
			// replay enrollment keys for a second, foreign container.
			body, err := json.Marshal(map[string]any{"containerID": containerID, "targetSessionID": first.sessionID, "expectedSetVersion": 3})
			if err != nil {
				t.Fatal(err)
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/select-active", strings.NewReader(string(body)))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", "positive-return-original-account")
			request.Header.Set("X-Account-Set-Caller-Slot", "2")
			request.Header.Set("X-CSRF-Token", second.csrf)
			request.Header.Set("X-Account-Set-Target-CSRF", first.csrf)
			for _, cookie := range []*http.Cookie{container, firstSlot, secondSlot} {
				request.AddCookie(cookie)
			}
			response, err := transport.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
			closeErr := response.Body.Close()
			var switched struct {
				CommitOutcome string `json:"commitOutcome"`
				SessionID     string `json:"sessionID"`
				SetVersion    uint64 `json:"setVersion"`
			}
			if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK || len(response.Cookies()) != 0 || json.Unmarshal(wire, &switched) != nil || switched.CommitOutcome != "committed" || switched.SessionID != first.sessionID || switched.SetVersion != 4 {
				t.Fatal("actual protected B to A switch did not preserve original account custody", response.StatusCode)
			}
		}
	}
}
