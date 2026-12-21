//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type referencePublicPairwiseUpdateWitness struct {
	policy oidc.SubjectPolicyConfig
}

func TestReferencePostgresPublicPairwiseClientUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthPublicPairwiseUpdate: &referencePublicPairwiseUpdateWitness{},
	})
}

func (w *referencePublicPairwiseUpdateWitness) configure(t *testing.T, c *reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	keys, ok := deps.EnvelopeKeys.(*keyring.Provider)
	if !ok || c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil {
		t.Fatal("public pairwise update requires the original public issuer and keyring")
	}
	policy := c.OAuthPublicOIDC.Protocol.ManagedClients
	policy.PublicOIDCUpdates, policy.PublicPairwiseUpdates = true, true
	policy.Redirects = []string{referenceOIDCRedirect, referenceOIDCReplacementRedirect, referenceOIDCPairwiseRedirect}
	registered, err := oauth.NewOIDCSubjectRegistration("pairwise", "rp.example", referenceOIDCPairwisePolicy, 1)
	if err != nil {
		t.Fatal(err)
	}
	policy.PublicPairwiseRegistrations = []oauth.OIDCSubjectRegistration{registered}
	w.policy = referencePairwiseSubjectPolicy(t, c.OAuthPublicOIDC.Protocol, keys)
}

func (w *referencePublicPairwiseUpdateWitness) compose(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
	return reference.ComposeStoresWithOAuthServerPublicPairwiseClientUpdates(c, d, w.policy, reference.OAuthOIDCClientCreateConfiguration{
		AdminNamespace: "reference-oidc-client-mutations", AdminKey: [32]byte{0xa6},
		Denied: func(context.Context, organizationhttp.AdminRateEvent) error { return identity.UnavailableError{} },
	})
}

func (w *referencePublicPairwiseUpdateWitness) composeNative(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
	issuer := *c.OAuthPublicOIDC
	policy := *issuer.Protocol.ManagedClients
	policy.PublicOIDCUpdates, policy.PublicPairwiseUpdates = false, false
	issuer.Protocol.ManagedClients = &policy
	c.OAuthPublicOIDC = &issuer
	return reference.ComposeStoresWithOAuthPublicOIDCPairwise(c, d, w.policy)
}

func (w *referencePublicPairwiseUpdateWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, currentClient func(context.Context, string) (oauth.Client, error), assertEffects func(string, int), dropManager func()) {
	t.Helper()
	admin, err := features.OAuthPublicOIDCAdministration()
	if err != nil || admin.InstallPairwiseSubjectKey(ctx) != nil || admin.ActivatePairwiseSubjectKey(ctx) != nil {
		t.Fatal("public pairwise key administration did not use existing native custody", err)
	}
	registered := c.OAuthPublicOIDC.Protocol.ManagedClients.PublicPairwiseRegistrations[0]
	var original referenceConsentDeleteGrant
	originalSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF, referenceConfidentialOIDCTrial{
		Label: "public-pairwise-before-update", Redirect: referenceOIDCRedirect, Public: true,
		SubjectRegistration: &registered, InitializeSigning: true,
		KeepLiveGrant: func(grant referenceConsentDeleteGrant) { original = grant },
	})
	if original.ClientSecret != "" || original.ClientID == "" || originalSubject == "" {
		t.Fatal("public pairwise issuance lost its independently verified subject or gained secret custody")
	}
	created, err := currentClient(ctx, original.ClientID)
	if err != nil || !created.Public || created.AuthenticationMethod != "none" || created.Version != 1 || created.SubjectRegistration == nil || *created.SubjectRegistration != registered {
		t.Fatal("actual registered public pairwise source differs from issuance", err)
	}
	var cookie *http.Cookie
	for _, candidate := range cookies {
		if candidate.Name == "__Host-session" {
			cookie = candidate
		}
	}
	if cookie == nil || wireCSRF == "" {
		t.Fatal("public pairwise update requires the genuine original browser custody")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	forbidden := []string{cookie.Value, wireCSRF, original.AccessToken, original.RefreshToken}
	call := func(request *http.Request, status int) map[string]json.RawMessage {
		t.Helper()
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("public pairwise HTTPS request failed", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatalf("%s: public pairwise HTTPS status %d, want %d with bounded verified output", request.URL.Path, response.StatusCode, status)
		}
		if len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("Location") != "" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("public pairwise management/rejection returned credential or redirect custody")
		}
		if request.URL.Path == "/v1/oauth-server/client-update" && (response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff") {
			t.Fatal("public pairwise management omitted its protected JSON response headers")
		}
		for _, secret := range forbidden {
			if bytes.Contains(wire, []byte(secret)) {
				t.Fatal("public pairwise HTTPS output disclosed borrowed secret custody")
			}
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(wire, &result) != nil {
			t.Fatal("public pairwise HTTPS output was not bounded JSON")
		}
		return result
	}
	post := func(key string, fields map[string]any, status int) map[string]json.RawMessage {
		t.Helper()
		forbidden = append(forbidden, key)
		wire, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/oauth-server/client-update", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookie)
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", wireCSRF)
		request.Header.Set("Idempotency-Key", key)
		return call(request, status)
	}
	input := map[string]any{"clientID": created.ID, "version": uint64(1), "public": true, "redirects": []string{referenceOIDCReplacementRedirect}, "scopes": []string{"openid"}, "postLogoutRedirects": []string{}}
	for _, variant := range []string{"class", "version", "sector", "subject"} {
		denied := maps.Clone(input)
		status := http.StatusForbidden
		switch variant {
		case "class":
			denied["public"] = false
			status = http.StatusBadRequest
		case "version":
			denied["version"] = uint64(2)
		case "sector":
			denied["redirects"] = []string{referenceOIDCPairwiseRedirect}
		case "subject":
			denied["subjectRegistration"] = map[string]any{"subjectType": "public"}
			status = http.StatusBadRequest
		}
		result := post("public-pairwise-denied-"+variant, denied, status)
		if len(result) != 1 || result["error"] == nil {
			t.Fatal("public pairwise denial disclosed metadata or acknowledged a mutation")
		}
		assertEffects(created.ID, 0)
	}
	wantClient := map[string]any{
		"id": created.ID, "owner": map[string]any{"platformID": created.Owner.PlatformID()}, "version": float64(2),
		"public": true, "authenticationMethod": "none", "resource": created.Resource,
		"deviceAuthorization": false, "humanCodeExchange": false, "apiKeyExchange": false,
		"redirects": []any{referenceOIDCReplacementRedirect}, "scopes": []any{"openid"}, "postLogoutRedirects": []any{},
		"subjectRegistration": map[string]any{"subjectType": "pairwise", "sectorHost": "rp.example", "sectorIdentifierURI": "", "policyID": registered.PolicyID(), "policyVersion": float64(1)},
	}
	assertResult := func(result map[string]json.RawMessage, replayed bool, original identity.CommandID) identity.CommandID {
		t.Helper()
		var metadata map[string]any
		var completionFields map[string]json.RawMessage
		var completion struct {
			Outcome   string             `json:"outcome"`
			CommandID identity.CommandID `json:"commandID"`
			Replayed  bool               `json:"replayed"`
		}
		if len(result) != 2 || json.Unmarshal(result["client"], &metadata) != nil || !reflect.DeepEqual(metadata, wantClient) || json.Unmarshal(result["completion"], &completionFields) != nil || len(completionFields) != 3 || json.Unmarshal(result["completion"], &completion) != nil || completion.Outcome != "committed" || completion.CommandID == "" || completion.Replayed != replayed || original != "" && completion.CommandID != original {
			t.Fatal("public pairwise replacement lost its closed immutable subject/class or original completion")
		}
		return completion.CommandID
	}
	const key = "public-pairwise-original-update"
	command := assertResult(post(key, input, http.StatusOK), false, "")
	updated, err := currentClient(ctx, created.ID)
	if err != nil || updated.Version != 2 || !updated.Public || updated.AuthenticationMethod != "none" || updated.SubjectRegistration == nil || *updated.SubjectRegistration != registered || !slices.Equal(updated.Redirects, []string{referenceOIDCReplacementRedirect}) {
		t.Fatal("current native public pairwise registration changed subject/class or missed replacement", err)
	}
	assertEffects(created.ID, 1)
	userInfo := func(access string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth2/userinfo", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+access)
		result := call(request, http.StatusUnauthorized)
		if result["sub"] != nil || result["email"] != nil || result["name"] != nil {
			t.Fatal("withdrawn public pairwise bearer disclosed account claims")
		}
	}
	userInfo(original.AccessToken)
	if !time.Now().Before(original.ValidUntil) {
		t.Fatal("old public pairwise access expired before metadata-update denial was established")
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {created.ID}, "refresh_token": {original.RefreshToken}}
	refresh, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/token", bytes.NewBufferString(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	refresh.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if result := call(refresh, http.StatusBadRequest); result["error"] == nil {
		t.Fatal("old public pairwise refresh authority survived metadata replacement")
	}
	assertResult(post(key, input, http.StatusOK), true, command)
	var current referenceConsentDeleteGrant
	stableSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF, referenceConfidentialOIDCTrial{
		Label: "public-pairwise-after-update", Redirect: referenceOIDCReplacementRedirect, Public: true, SubjectRegistration: &registered,
		ExistingClient: &referenceConsentDeleteGrant{ClientID: created.ID, ClientVersion: 2},
		KeepLiveGrant:  func(grant referenceConsentDeleteGrant) { current = grant }, ContinueAfterCapture: true,
	})
	if stableSubject != originalSubject || current.ClientSecret != "" {
		t.Fatal("public pairwise update changed the independently verified stable subject or acquired a secret")
	}
	userInfo(current.AccessToken)
	assertEffects(created.ID, 1)
	dropManager()
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err != nil || !observed.Authenticated {
		t.Fatal("management withdrawal did not preserve the genuine ordinary browser session", err)
	}
	for _, request := range []struct {
		key     string
		version uint64
	}{{key: key, version: 1}, {key: "public-pairwise-withdrawn-fresh", version: 2}} {
		denied := maps.Clone(input)
		denied["version"] = request.version
		if result := post(request.key, denied, http.StatusForbidden); len(result) != 1 || result["error"] == nil {
			t.Fatal("withdrawn public pairwise management disclosed original or fresh metadata")
		}
	}
	assertEffects(created.ID, 1)
}
