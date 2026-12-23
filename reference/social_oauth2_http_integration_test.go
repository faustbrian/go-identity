//go:build integration

package reference_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresGenericOAuth2HTTP(t *testing.T) {
	for _, scenario := range []struct {
		name    string
		subject int64
		denied  bool
	}{{"linked-account", 7001, false}, {"unlinked-subject-denied", 7002, false}, {"provider-denied", 7001, true}} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := &referenceSocialOAuth2HTTPFixture{signinSubject: scenario.subject, denied: scenario.denied}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSignin: true,
				socialOAuth2HTTP: fixture,
			}, true)
		})
	}
}

type referenceOAuth2Grant struct {
	challenge string
	subject   int64
}

// Only the generic provider's HTTPS boundary is controlled. All browser,
// transaction, PKCE, account and session effects use the actual Reference graph.
type referenceSocialOAuth2HTTPFixture struct {
	provider         *oauth.OAuth2UserInfoProvider
	server           *httptest.Server
	redirect         string
	signinSubject    int64
	denied           bool
	mu               sync.Mutex
	grants           map[string]referenceOAuth2Grant
	access           map[string]int64
	authorizations   int
	exchanges, reads int
}

func (f *referenceSocialOAuth2HTTPFixture) configure(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	f.redirect = origin + "/v1/oauth/callback"
	f.grants, f.access = make(map[string]referenceOAuth2Grant), make(map[string]int64)
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	provider, err := oauth.NewOAuth2UserInfoProvider(oauth.OAuth2UserInfoConfig{
		ID: "generic-oauth2", Version: 1, Issuer: f.server.URL,
		AuthorizationEndpoint: f.server.URL + "/authorize", TokenEndpoint: f.server.URL + "/token", UserInfoEndpoint: f.server.URL + "/user",
		RedirectURI: f.redirect, ClientID: "generic-client", ClientSecret: []byte("synthetic-generic-client-secret"), ClientAuthentication: oauth.ClientSecretPost,
		Scopes: []string{"profile"}, SubjectClaim: "id", SubjectEncoding: oauth.OAuth2PositiveIntegerSubject,
		HTTPClient: f.server.Client(), Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal("construct generic OAuth2 provider", err)
	}
	f.provider = provider
	t.Cleanup(provider.Close)
	c.SocialOAuth.Providers = []oauth.Provider{provider}
}

func (f *referenceSocialOAuth2HTTPFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/authorize":
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 8 || query.Get("client_id") != "generic-client" || query.Get("redirect_uri") != f.redirect ||
			query.Get("response_type") != "code" || query.Get("response_mode") != "query" || query.Get("scope") != "profile" ||
			query.Get("code_challenge_method") != "S256" || len(query.Get("code_challenge")) != 43 || len(query.Get("state")) != 43 || query.Has("nonce") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.authorizations++
		number := f.authorizations
		f.mu.Unlock()
		callback := url.Values{"state": {query.Get("state")}}
		if number > 1 && f.denied {
			callback.Set("error", "access_denied")
		} else {
			code, err := referenceGenericOAuth2Opaque()
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			subject := int64(7001)
			if number > 1 {
				subject = f.signinSubject
			}
			f.mu.Lock()
			f.grants[code] = referenceOAuth2Grant{challenge: query.Get("code_challenge"), subject: subject}
			f.mu.Unlock()
			callback.Set("code", code)
		}
		http.Redirect(w, r, f.redirect+"?"+callback.Encode(), http.StatusSeeOther)
	case r.Method == http.MethodPost && r.URL.Path == "/token":
		f.mu.Lock()
		f.exchanges++
		f.mu.Unlock()
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.ParseForm() != nil || r.URL.RawQuery != "" || len(r.PostForm) != 6 || r.Header.Get("Authorization") != "" ||
			r.PostForm.Get("client_id") != "generic-client" || r.PostForm.Get("client_secret") != "synthetic-generic-client-secret" ||
			r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != f.redirect {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		grant, ok := f.grants[r.PostForm.Get("code")]
		delete(f.grants, r.PostForm.Get("code"))
		f.mu.Unlock()
		digest := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(digest[:]) != grant.challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		access, err := referenceGenericOAuth2Opaque()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.mu.Lock()
		f.access[access] = grant.subject
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "scope": "profile", "expires_in": 600})
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		f.mu.Lock()
		f.reads++
		subject, ok := f.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		f.mu.Unlock()
		if !ok || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": subject, "email": "registered@example.invalid"})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func referenceGenericOAuth2Opaque() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func (f *referenceSocialOAuth2HTTPFixture) prove(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, user identity.UserID, original []*http.Cookie, csrf string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	appURL, _ := url.Parse(endpoint)
	jar.SetCookies(appURL, original)
	app := *base
	app.Jar = jar
	app.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(client *http.Client, method, path string, body any, csrfToken, key string) (*http.Response, []byte) {
		t.Helper()
		var input io.Reader
		if body != nil {
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			input = strings.NewReader(string(encoded))
		}
		request, err := http.NewRequestWithContext(ctx, method, endpoint+path, input)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
		}
		if csrfToken != "" {
			request.Header.Set("X-CSRF-Token", csrfToken)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		response.Body.Close()
		if err != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("invalid bounded noncacheable OAuth2 response", err)
		}
		return response, wire
	}
	start := func(client *http.Client, link bool, flow string) string {
		t.Helper()
		body := map[string]any{"provider": "generic-oauth2", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"profile"}, "signupDisabled": true}
		path, key, token := "/v1/account/link-start", "generic-http-link", csrf
		if !link {
			path, key, token = "/v1/oauth/signin-start", "generic-http-signin", ""
			body["flowID"], body["remember"] = flow, false
		}
		response, wire := call(client, http.MethodPost, path, body, token, key)
		var output struct{ RedirectURI, TransactionID string }
		if response.StatusCode != 200 || json.Unmarshal(wire, &output) != nil || output.TransactionID == "" {
			t.Fatal("generic OAuth2 HTTP initiation", response.StatusCode)
		}
		retry, retryWire := call(client, http.MethodPost, path, body, token, key)
		var repeated struct{ RedirectURI, TransactionID string }
		if retry.StatusCode != 200 || json.Unmarshal(retryWire, &repeated) != nil || repeated != output {
			t.Fatal("keyed retry replaced original transaction", retry.StatusCode)
		}
		return output.RedirectURI
	}
	authorize := func(target string) string {
		t.Helper()
		providerClient := *f.server.Client()
		providerClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := providerClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		location := response.Header.Get("Location")
		parsed, err := url.Parse(location)
		if response.StatusCode != 303 || err != nil || parsed.Query().Has("iss") || parsed.Scheme+"://"+parsed.Host+parsed.Path != f.redirect {
			t.Fatal("generic authorization lost exact distinct callback", response.StatusCode)
		}
		return location
	}
	callback := func(client *http.Client, target string) *http.Response {
		t.Helper()
		parsed, _ := url.Parse(target)
		response, _ := call(client, http.MethodGet, parsed.RequestURI(), nil, "", "")
		return response
	}
	linked := callback(&app, authorize(start(&app, true, "")))
	if linked.StatusCode != 303 || linked.Header.Get("Location") != origin+"/social/complete" || len(linked.Cookies()) != 0 {
		t.Fatal("explicit generic OAuth2 link failed", linked.StatusCode)
	}
	freshJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	signin := app
	signin.Jar = freshJar
	issued, wire := call(&signin, http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "oauth", "remember": false}, "", "")
	var flow struct{ FlowID string }
	if issued.StatusCode != 200 || json.Unmarshal(wire, &flow) != nil || flow.FlowID == "" {
		t.Fatal("original OAuth2 browser flow", issued.StatusCode)
	}
	target := authorize(start(&signin, false, flow.FlowID))
	injected, _ := url.Parse(target)
	query := injected.Query()
	query.Set("iss", f.server.URL)
	injected.RawQuery = query.Encode()
	rejected := callback(&signin, injected.String())
	if rejected.StatusCode != 400 || len(rejected.Cookies()) != 0 {
		t.Fatal("generic OAuth2 accepted injected issuer", rejected.StatusCode)
	}
	signed := callback(&signin, target)
	denied := f.denied || f.signinSubject != 7001
	if denied {
		if len(signed.Cookies()) != 0 {
			t.Fatal("denied OAuth2 subject acquired local session", signed.StatusCode)
		}
		if f.denied {
			if signed.StatusCode != 303 || signed.Header.Get("Location") != origin+"/social/error" {
				t.Fatal("provider denial did not preserve original error callback", signed.StatusCode)
			}
		} else if signed.StatusCode != http.StatusForbidden || signed.Header.Get("Location") != "" {
			t.Fatal("unlinked subject was not a definite non-issuing refusal", signed.StatusCode)
		}
	} else if signed.StatusCode != 303 || signed.Header.Get("Location") != origin+"/social/complete" || len(signed.Cookies()) != 2 {
		t.Fatal("generic OAuth2 signin did not deliver exact fresh session", signed.StatusCode)
	}
	for _, cookie := range signed.Cookies() {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
			t.Fatal("generic OAuth2 changed original browser lifetime")
		}
	}
	current, currentWire := call(&signin, http.MethodGet, "/v1/session/get", nil, "", "")
	var state struct {
		Authenticated bool
		Principal     struct{ UserID string }
	}
	if current.StatusCode != 200 || json.Unmarshal(currentWire, &state) != nil || state.Authenticated == denied || !denied && state.Principal.UserID != string(user) {
		t.Fatal("common session owner did not enforce generic OAuth2 result", current.StatusCode)
	}
	replay := callback(&signin, target)
	if len(replay.Cookies()) != 0 {
		t.Fatal("generic OAuth2 callback retry recreated credentials")
	}
	wantExchanges := 2
	if f.denied {
		wantExchanges = 1
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authorizations != 2 || f.exchanges != wantExchanges || f.reads != wantExchanges || len(f.grants) != 0 {
		t.Fatal("generic code exchange and UserInfo were not consumed exactly once", f.authorizations, f.exchanges, f.reads)
	}
}
