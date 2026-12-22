//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresOAuthResourceVerificationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthResourceAccess: &referenceOAuthResourceAccessWitness{},
	})
}

// referenceOAuthResourceAccessWitness selects the configured human code
// client, makes this Reference origin its protected resource and keeps the
// client's secret for the genuine code exchange.
type referenceOAuthResourceAccessWitness struct{ secret string }

func (w *referenceOAuthResourceAccessWitness) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	human := configureReferenceConfidentialOIDCHumanExchange(t, c)
	w.secret = human.secret
	p := &c.OAuthConfidentialOIDC.Protocol
	p.Resource = origin
	for i := range p.Clients {
		p.Clients[i].Resource = origin
	}
	if _, err := p.Validated(); err != nil {
		t.Fatal("resource-origin issuer selection is invalid", err)
	}
}

func (w *referenceOAuthResourceAccessWitness) selection(t *testing.T) reference.OAuthResourceVerificationConfiguration {
	t.Helper()
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	return reference.OAuthResourceVerificationConfiguration{ClientID: referenceHumanExchangeClient, ClientVersion: 1, TenantID: otpTenant, Scopes: scopes}
}

// prove reads the RFC 9728 document over HTTPS, obtains an access token through
// the real browser consent and Basic code exchange, and verifies it with the
// same native verifier that the document describes.
func (w *referenceOAuthResourceAccessWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, server *reference.Server, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(req *http.Request, want int) ([]byte, http.Header) {
		t.Helper()
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("Reference HTTPS request failed", req.URL.Path)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		if err != nil || resp.StatusCode != want || resp.TLS == nil {
			t.Fatal("unexpected Reference response", req.URL.Path, resp.StatusCode, string(body))
		}
		return body, resp.Header
	}
	request := func(method, path, contentType, body string) *http.Request {
		t.Helper()
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, payload)
		if err != nil {
			t.Fatal("invalid local request")
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		return req
	}

	wire, headers := call(request(http.MethodGet, "/.well-known/oauth-protected-resource", "", ""), http.StatusOK)
	var metadata oauth.ProtectedResourceMetadata
	want := oauth.ProtectedResourceMetadata{Resource: origin, AuthorizationServers: []string{origin}, ScopesSupported: []string{"identity:read"}, BearerMethodsSupported: []string{"header"}}
	if json.Unmarshal(wire, &metadata) != nil || !reflect.DeepEqual(metadata, want) || headers.Get("Cache-Control") != "no-store" {
		t.Fatal("RFC 9728 metadata does not describe this resource", string(wire))
	}

	// The server's challenger points at the document it mounts: the
	// resource_metadata URL of a real challenge fetches exactly that document.
	challenger, err := server.OAuthResourceChallenger()
	if err != nil || challenger == nil {
		t.Fatal("protected-resource route mounted without its challenger", err)
	}
	recorded := httptest.NewRecorder()
	challenger.Write(recorded, oauth.ErrInvalidResourceToken, "identity:read")
	challenge := recorded.Header().Get("WWW-Authenticate")
	const pointer = `Bearer resource_metadata="`
	if recorded.Code != http.StatusUnauthorized || !strings.HasPrefix(challenge, pointer) || !strings.HasSuffix(challenge, `, error="invalid_token"`) {
		t.Fatal("server challenger did not write the invalid-token challenge", recorded.Code, challenge)
	}
	target := strings.TrimPrefix(challenge, pointer)
	target = target[:strings.IndexByte(target, '"')]
	if !strings.HasPrefix(target, origin+"/") {
		t.Fatal("challenge points at another origin", target)
	}
	wire, headers = call(request(http.MethodGet, strings.TrimPrefix(target, origin), "", ""), http.StatusOK)
	var pointed oauth.ProtectedResourceMetadata
	if json.Unmarshal(wire, &pointed) != nil || !reflect.DeepEqual(pointed, want) {
		t.Fatal("challenge resource_metadata does not fetch the mounted document", string(wire))
	}

	type tokens struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Scope   string `json:"scope"`
	}
	// obtain runs the genuine browser consent and Basic code exchange for one
	// configured client of this issuer.
	obtain := func(clientID, secret, state string) tokens {
		t.Helper()
		verifier := strings.Repeat(state[:1], 43)
		challenge, err := oauth.S256Challenge(verifier)
		if err != nil {
			t.Fatal(err)
		}
		query := url.Values{"response_type": {"code"}, "scope": {"identity:read"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
			"resource": {origin}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
		start := request(http.MethodGet, "/oauth2/authorize?"+query.Encode(), "", "")
		for _, cookie := range cookies {
			start.AddCookie(cookie)
		}
		wire, _ := call(start, http.StatusOK)
		var interaction struct{ Outcome, Continuation string }
		if json.Unmarshal(wire, &interaction) != nil || interaction.Outcome != "consent_required" || interaction.Continuation == "" {
			t.Fatal("signed-in browser did not receive native consent for the resource scope", clientID, string(wire))
		}
		approval, err := json.Marshal(map[string]any{"client_id": clientID, "continuation": interaction.Continuation, "approve": true})
		if err != nil {
			t.Fatal(err)
		}
		approve := request(http.MethodPost, "/oauth2/continue", "application/json", string(approval))
		approve.Header.Set("Origin", origin)
		approve.Header.Set("X-CSRF-Token", wireCSRF)
		for _, cookie := range cookies {
			approve.AddCookie(cookie)
		}
		_, headers := call(approve, http.StatusSeeOther)
		location, err := url.Parse(headers.Get("Location"))
		if err != nil || location.Query().Get("code") == "" || location.Query().Get("iss") != origin || location.Query().Get("state") != state {
			t.Fatal("consent did not return the guarded callback", clientID)
		}
		exchange := request(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", url.Values{"grant_type": {"authorization_code"},
			"code": {location.Query().Get("code")}, "redirect_uri": {referenceOIDCRedirect}, "code_verifier": {verifier}}.Encode())
		exchange.SetBasicAuth(clientID, secret)
		wire, _ = call(exchange, http.StatusOK)
		var issued tokens
		if json.Unmarshal(wire, &issued) != nil || issued.Access == "" || issued.Refresh == "" || !slices.Contains(strings.Fields(issued.Scope), "identity:read") {
			t.Fatal("Basic code exchange did not issue resource-scoped tokens", clientID)
		}
		return issued
	}
	issued := obtain(referenceHumanExchangeClient, w.secret, "resource-state")

	principal, err := features.VerifyOAuthResourceAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: issued.Access, Scope: "identity:read"})
	if err != nil || principal.Resource() != origin || principal.TenantID() != otpTenant || principal.Subject() == "" || principal.RequireScope("identity:read") != nil {
		t.Fatal("native verifier rejected genuine resource access", err)
	}
	// The graph's ordinary managed confidential OIDC client gets a genuine
	// access token from the same issuer and resource, but it is not the client
	// this resource admits.
	var foreign referenceConsentDeleteGrant
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF, referenceConfidentialOIDCTrial{
		Label: "-foreign", Redirect: referenceOIDCRedirect, InitializeSigning: true,
		KeepLiveGrant: func(grant referenceConsentDeleteGrant) { foreign = grant },
	})
	if foreign.AccessToken == "" || foreign.ClientID == referenceHumanExchangeClient {
		t.Fatal("ordinary managed OIDC client did not receive its own access token")
	}
	// The foreign token is live for its own client, so its denial below comes
	// from the resource's client binding, not from an expired or revoked token.
	introspect := request(http.MethodPost, "/oauth2/introspect", "application/x-www-form-urlencoded", url.Values{"token": {foreign.AccessToken}}.Encode())
	introspect.SetBasicAuth(foreign.ClientID, foreign.ClientSecret)
	wire, _ = call(introspect, http.StatusOK)
	var introspection struct {
		Active   bool   `json:"active"`
		ClientID string `json:"client_id"`
	}
	if json.Unmarshal(wire, &introspection) != nil || !introspection.Active || introspection.ClientID != foreign.ClientID {
		t.Fatal("foreign client token is not active for its own client", string(wire))
	}
	proveReferenceResourceCompositionRefusesUnselectedClients(t, c, deps, foreign.ClientID, w.selection(t))
	for name, row := range map[string]struct {
		request oauth.ResourceVerifyRequest
		want    error
	}{
		"refresh token":        {oauth.ResourceVerifyRequest{AccessToken: issued.Refresh, Scope: "identity:read"}, oauth.ErrInvalidResourceToken},
		"unknown token":        {oauth.ResourceVerifyRequest{AccessToken: strings.Repeat("A", 43), Scope: "identity:read"}, oauth.ErrInvalidResourceToken},
		"foreign client token": {oauth.ResourceVerifyRequest{AccessToken: foreign.AccessToken, Scope: "identity:read"}, oauth.ErrInvalidResourceToken},
		"unsupported scope":    {oauth.ResourceVerifyRequest{AccessToken: issued.Access, Scope: "identity:write"}, oauth.ErrInvalidScope},
	} {
		if _, err := features.VerifyOAuthResourceAccess(ctx, row.request); !errors.Is(err, row.want) {
			t.Fatal("resource verification misclassified", name, err)
		}
	}
}

// proveReferenceResourceCompositionRefusesUnselectedClients composes the same
// graph for a managed client ID and for the human client at another version;
// both must be refused before any native verifier exists.
func proveReferenceResourceCompositionRefusesUnselectedClients(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies, managedID string, selected reference.OAuthResourceVerificationConfiguration) {
	t.Helper()
	managed := selected
	managed.ClientID = managedID
	nextVersion := selected
	nextVersion.ClientVersion++
	for name, selection := range map[string]reference.OAuthResourceVerificationConfiguration{"managed client": managed, "human client next version": nextVersion} {
		stores, err := reference.ComposeStoresWithOAuthResourceVerification(c, deps, referenceHumanExchangeNamespace, selection)
		var invalid identity.InvalidInputError
		if err == nil {
			_ = stores.Close(context.Background())
		}
		if !errors.As(err, &invalid) || invalid.Field != "reference_oauth_resource_verification" {
			t.Fatal("resource composition accepted an unselected client", name, err)
		}
	}
}
