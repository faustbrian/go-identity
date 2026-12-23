//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// referencePlatformAudience is the configured platform client ID that
// direct-token signin accepts for the controlled generic OIDC provider.
const referencePlatformAudience = "reference-platform-client"

func TestReferencePostgresConfiguredOIDCSigninTokenHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true}, true)
}

// platformIDToken signs an ID token the way a platform SDK receives one from
// the provider: issued to the platform client, bound to the start's nonce.
func (p *referenceSocialOIDCIssuer) platformIDToken(t *testing.T, subject, nonce string) []byte {
	t.Helper()
	now := time.Now().UTC()
	claims, err := json.Marshal(map[string]any{"iss": p.server.URL, "aud": referencePlatformAudience, "sub": subject, "nonce": nonce, "iat": now.Unix(), "auth_time": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"social-test-key"}`))
	input := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	a, b, err := ecdsa.Sign(rand.Reader, p.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	a.FillBytes(signature[:32])
	b.FillBytes(signature[32:])
	return []byte(input + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func socialTransactionIntact(t *testing.T, ctx context.Context, d reference.ReferenceDependencies, transaction string) bool {
	t.Helper()
	var intact bool
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=1 AND secrets_erased_at IS NULL AND pkce_ciphertext IS NOT NULL AND state_proof_ciphertext IS NOT NULL FROM identity_social.transactions WHERE transaction_id=$1`, transaction).Scan(&intact); err != nil {
		t.Fatal(err)
	}
	return intact
}

// The redirect start r/start is already committed on the original flow. Token
// starts on the same flow are separate transactions under their own keys.
func proveNativeSocialSigninToken(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, service *oauthpg.SigninCompletionService, r oauth.SigninStartRequest, start oauth.SigninStartResult, f *nativeSigninCompletionFixture) {
	t.Helper()
	tokenStart := func(key string) (oauth.SigninStartRequest, oauth.SigninStartResult) {
		t.Helper()
		request := r
		request.TokenMode = true
		var err error
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		out, err := owner.SigninStart(ctx, request)
		if err != nil || len(out.State) != 43 || len(out.Nonce) != 43 || out.State == out.Nonce || out.RedirectURI != (url.URL{}) || out.TransactionID == "" || out.TransactionID == start.TransactionID {
			t.Fatal("token-mode start did not return a separate state and nonce", err)
		}
		replayed, err := owner.SigninStart(ctx, request)
		if err != nil || replayed.State != out.State || replayed.Nonce != out.Nonce || replayed.TransactionID != out.TransactionID || !replayed.ExpiresAt.Equal(out.ExpiresAt) {
			t.Fatal("token-mode retry renewed or replaced its transaction", err)
		}
		return request, out
	}
	crossMode := r
	crossMode.TokenMode = true
	var conflict identity.ConflictError
	if _, err := owner.SigninStart(ctx, crossMode); !errors.As(err, &conflict) {
		t.Fatal("redirect idempotency key adopted token mode", err)
	}
	_, tokenOut := tokenStart("native-social-token")
	_, unlinkedOut := tokenStart("native-social-token-unlinked")
	profile := c.SocialOAuth.Providers[0].Profile()
	present := func(state string, token []byte) (oauth.SigninCallbackResult, error) {
		return service.SigninToken(ctx, oauth.SigninTokenRequest{TenantID: r.TenantID, Provider: r.Provider, State: state, Credential: oauth.TokenCredential{IDToken: token, Audience: referencePlatformAudience}, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
	}
	signinToken := func(state, subject, nonce string) (oauth.SigninCallbackResult, error) {
		token := f.provider.platformIDToken(t, subject, nonce)
		defer clear(token)
		return present(state, token)
	}
	before := f.provider.exchanges.Load()

	// A redirect transaction is never completed by a presented token, even one
	// bound to its own nonce.
	redirectState, redirectNonce := start.RedirectURI.Query().Get("state"), start.RedirectURI.Query().Get("nonce")
	if refused, err := signinToken(redirectState, "stable-provider-subject", redirectNonce); err == nil || refused.Session.Token != (session.Token{}) {
		t.Fatal("signin-token completed a redirect-mode transaction", err)
	}
	if !socialTransactionIntact(t, ctx, d, start.TransactionID) {
		t.Fatal("refused cross-mode token consumed the redirect transaction")
	}
	// A token transaction is never completed by a redirect callback.
	parsed, err := oauth.ParseQueryCallback(ctx, (url.Values{"code": {"not-exchanged"}, "state": {tokenOut.State}, "iss": {profile.Issuer}}).Encode(), profile)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Destroy()
	callback := oauth.SigninCallbackRequest{Callback: parsed, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device}
	if refused, err := service.Callback(ctx, callback); err == nil || refused.Session.Token != (session.Token{}) {
		t.Fatal("redirect callback completed a token-mode transaction", err)
	}
	if !socialTransactionIntact(t, ctx, d, tokenOut.TransactionID) || f.provider.exchanges.Load() != before {
		t.Fatal("refused cross-mode callback consumed the token transaction or exchanged")
	}

	// An unlinked provider subject fails closed exactly like the callback.
	if refused, err := signinToken(unlinkedOut.State, "unlinked-provider-subject", unlinkedOut.Nonce); err == nil || refused.Session.Token != (session.Token{}) {
		t.Fatal("unlinked provider subject acquired a session", err)
	}

	token := f.provider.platformIDToken(t, "stable-provider-subject", tokenOut.Nonce)
	result, err := present(tokenOut.State, token)
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("valid platform ID token did not issue one committed session", err)
	}
	signedIn, ok := result.Outcome.Identity()
	if !ok || signedIn.UserID != f.user || signedIn.Outcome != "signin" || signedIn.ProviderID != profile.ID || f.provider.exchanges.Load() != before {
		t.Fatal("token signin selected another account or exchanged a code")
	}
	spec, err := result.Session.Session.Bindings()
	if err != nil || spec.UserID != f.user || spec.Authentication.Proof.Method != "oauth" || spec.Authentication.CredentialID == "" {
		t.Fatal("token signin fabricated session provenance", err)
	}
	var erased bool
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=2 AND secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL FROM identity_social.transactions WHERE transaction_id=$1`, tokenOut.TransactionID).Scan(&erased); err != nil || !erased {
		t.Fatal("token signin retained one-use state custody", err)
	}
	// The nonce is one-use: replaying the same token, or another token for the
	// same transaction, yields no session or historical receipt.
	for _, replay := range [][]byte{token, f.provider.platformIDToken(t, "stable-provider-subject", tokenOut.Nonce)} {
		replayed, err := present(tokenOut.State, replay)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || replayed.Session.Token != (session.Token{}) || replayed.Session.CommandID != "" {
			t.Fatal("replayed token was not refused", err)
		}
	}
}

// The real configured graph links the account first. A fresh browser takes the
// public preauth, token-mode start and signin-token routes over HTTPS.
func proveReferenceSocialSigninTokenHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path, requestOrigin string, body any, headers map[string]string) *http.Response {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(string(encoded)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal("configured OAuth public request", err)
		}
		return out
	}
	preauth := post("/v1/session/preauth-issue", origin, map[string]any{"method": "oauth", "remember": false}, nil)
	var flow struct {
		FlowID string `json:"flowID"`
	}
	err = json.NewDecoder(preauth.Body).Decode(&flow)
	preauth.Body.Close()
	if preauth.StatusCode != 200 || err != nil || flow.FlowID == "" {
		t.Fatal("public OAuth original browser issuance failed", preauth.StatusCode, err)
	}
	startBody := map[string]any{"flowID": flow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}
	startToken := func(key string) (string, string) {
		t.Helper()
		body := map[string]any{"mode": "token"}
		for name, value := range startBody {
			body[name] = value
		}
		out := post("/v1/oauth/signin-start", origin, body, map[string]string{"Idempotency-Key": key})
		var result struct{ State, Nonce, TransactionID, RedirectURI string }
		err := json.NewDecoder(out.Body).Decode(&result)
		out.Body.Close()
		if out.StatusCode != 200 || err != nil || len(result.State) != 43 || len(result.Nonce) != 43 || result.TransactionID == "" || result.RedirectURI != "" {
			t.Fatal("public token-mode initiation failed", out.StatusCode, err)
		}
		return result.State, result.Nonce
	}
	state, nonce := startToken("reference-http-token")
	if retried, again := startToken("reference-http-token"); retried != state || again != nonce {
		t.Fatal("HTTP token-mode retry renewed or replaced its transaction")
	}
	redirect := post("/v1/oauth/signin-start", origin, startBody, map[string]string{"Idempotency-Key": "reference-http-redirect"})
	var redirectResult struct{ RedirectURI string }
	err = json.NewDecoder(redirect.Body).Decode(&redirectResult)
	redirect.Body.Close()
	authorize, parseErr := url.Parse(redirectResult.RedirectURI)
	if redirect.StatusCode != 200 || err != nil || parseErr != nil {
		t.Fatal("public redirect initiation failed", redirect.StatusCode, err)
	}
	signinToken := func(requestOrigin, state, subject, nonce string) *http.Response {
		t.Helper()
		token := provider.platformIDToken(t, subject, nonce)
		defer clear(token)
		return post("/v1/oauth/signin-token", requestOrigin, map[string]any{"state": state, "idToken": string(token), "audience": referencePlatformAudience}, nil)
	}
	refused := func(out *http.Response, status int, why string) {
		t.Helper()
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		if out.StatusCode != status || len(out.Cookies()) != 0 {
			t.Fatal(why, out.StatusCode)
		}
	}
	before := provider.exchanges.Load()
	refused(signinToken(origin, authorize.Query().Get("state"), "stable-provider-subject", authorize.Query().Get("nonce")), http.StatusForbidden, "signin-token completed a redirect-mode transaction")
	crossCallback, err := client.Get(endpoint + "/v1/oauth/callback?" + (url.Values{"code": {"not-exchanged"}, "state": {state}, "iss": {provider.server.URL}}).Encode())
	if err != nil {
		t.Fatal(err)
	}
	refused(crossCallback, http.StatusForbidden, "redirect callback completed a token-mode transaction")
	refused(signinToken("https://foreign.example", state, "stable-provider-subject", nonce), http.StatusForbidden, "foreign origin reached signin-token")

	out := signinToken(origin, state, "stable-provider-subject", nonce)
	var status struct{ Status string }
	err = json.NewDecoder(out.Body).Decode(&status)
	out.Body.Close()
	if out.StatusCode != 200 || err != nil || status.Status != "signed_in" || len(out.Cookies()) != 2 || provider.exchanges.Load() != before {
		t.Fatal("public signin-token did not deliver one committed session", out.StatusCode, err)
	}
	csrf := ""
	for _, cookie := range out.Cookies() {
		if !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
			t.Fatal("token signin cookie scope or Remember choice changed")
		}
		if cookie.Name == "__Host-identity_csrf" {
			if cookie.HttpOnly {
				t.Fatal("token signin stranded the synchronizer token")
			}
			csrf = cookie.Value
		} else if !cookie.HttpOnly {
			t.Fatal("token signin authentication cookie became browser-readable")
		}
	}
	read := func(want bool) {
		t.Helper()
		got, err := client.Get(endpoint + "/v1/session/get")
		if err != nil {
			t.Fatal(err)
		}
		defer got.Body.Close()
		var state struct {
			Authenticated bool `json:"authenticated"`
			Principal     struct {
				UserID string `json:"userID"`
			} `json:"principal"`
		}
		if got.StatusCode != 200 || json.NewDecoder(got.Body).Decode(&state) != nil || state.Authenticated != want || want && state.Principal.UserID != string(user) {
			t.Fatal("common session owner did not read the token signin identity", got.StatusCode)
		}
	}
	read(true)
	refused(signinToken(origin, state, "stable-provider-subject", nonce), http.StatusForbidden, "replayed platform token was not refused")
	logout := post("/v1/session/signout", origin, map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	logout.Body.Close()
	if logout.StatusCode != 200 {
		t.Fatal("strict logout after token signin failed", logout.StatusCode)
	}
	read(false)
}
