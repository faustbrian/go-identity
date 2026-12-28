//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferenceGenericOIDCFirstAccount(t *testing.T) {
	for _, mode := range []string{"verified", "unverified"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCSignup: mode}, true)
		})
	}
}

func configureReferenceSocialSignup(t *testing.T, c *reference.StoreConfiguration, p *referenceSocialOIDCIssuer, mode string) {
	t.Helper()
	configureReferenceSocialSigninHTTP(t, c)
	p.signupEmail, p.signupEmailVerified = "first-oidc@example.test", mode != "unverified"
	redirect, responseMode := p.redirect, ""
	if mode == "form-post" || mode == "form-post-refusals" {
		// The form_post provider returns only to its own callback route, and
		// the query callback is not mounted for it.
		p.formPostRedirect = strings.TrimSuffix(p.redirect, "/v1/oauth/callback") + "/v1/oauth/callback/form-post"
		redirect, responseMode = p.formPostRedirect, "form_post"
		c.HTTPSocialOAuth.Callback, c.HTTPSocialOAuth.LinkStart, c.HTTPSocialOAuth.FormPost = false, false, true
	}
	provider, err := oauth.NewOIDCProviderWithClaims(oauth.OIDCConfig{ID: "reference-oidc", Version: 1, Issuer: p.server.URL, AuthorizationEndpoint: p.server.URL + "/authorize", TokenEndpoint: p.server.URL + "/token", RedirectURI: redirect, ResponseMode: responseMode, ClientID: "reference-social-client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid", "profile"}, Algorithms: []string{"ES256"}, KeySet: p, HTTPClient: p.server.Client(), Timeout: 2 * time.Second}, oauth.OIDCClaimProjectionConfig{Names: []string{"email", "email_verified"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	c.SocialOAuth.Providers = []oauth.Provider{provider}
	c.SocialOAuth.Signin.Signup = &reference.SocialOAuthSignupConfiguration{Provider: provider, PolicyVersion: 9}
}

func proveReferenceSocialSignup(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, deps reference.ReferenceDependencies, mode string, provider ...*referenceSocialOIDCIssuer) {
	t.Helper()
	if mode == "form-post" || mode == "form-post-refusals" {
		proveReferenceSocialFormPost(t, ctx, base, endpoint, origin, deps, provider[0], mode == "form-post-refusals")
		return
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if path == "/v1/oauth/signin-start" {
			r.Header.Set("Idempotency-Key", "first-oidc-signup")
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	preauth := post("/v1/session/preauth-issue", `{"method":"oauth","remember":false}`)
	var flow struct{ FlowID string }
	err = json.NewDecoder(preauth.Body).Decode(&flow)
	preauth.Body.Close()
	if preauth.StatusCode != 200 || err != nil || flow.FlowID == "" {
		t.Fatal("signup preauth", preauth.StatusCode, err)
	}
	body, _ := json.Marshal(map[string]any{"flowID": flow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true})
	start := post("/v1/oauth/signin-start", string(body))
	var initiated struct{ RedirectURI string }
	err = json.NewDecoder(start.Body).Decode(&initiated)
	start.Body.Close()
	if start.StatusCode != 200 || err != nil || initiated.RedirectURI == "" {
		t.Fatal("signup start", start.StatusCode, err)
	}
	authorized, err := client.Get(initiated.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	authorized.Body.Close()
	callbackURL := authorized.Header.Get("Location")
	callback, err := client.Get(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	var refusal struct{ Error string }
	if mode == "unverified" {
		err = json.NewDecoder(callback.Body).Decode(&refusal)
	}
	callback.Body.Close()
	var users, accounts, mailboxes, sessions int
	query := `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts),(SELECT count(*) FROM identity.identifiers WHERE kind='email' AND verified),(SELECT count(*) FROM session_store.sessions)`
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, query).Scan(&users, &accounts, &mailboxes, &sessions); err != nil {
		t.Fatal(err)
	}
	if mode == "unverified" {
		if err != nil || callback.StatusCode != http.StatusForbidden || refusal.Error != "denied" || users != 0 || accounts != 0 || mailboxes != 0 || sessions != 0 || len(callback.Cookies()) != 0 {
			t.Fatal("unverified provider email did not deny without local authority", callback.StatusCode, refusal.Error, users, accounts, mailboxes, sessions)
		}
		var aborted, released, erased int
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.oauth.callback' AND state='aborted'),(SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.oauth.callback' AND state='released' AND uses=0),(SELECT count(*) FROM identity_social.transactions WHERE version=2 AND secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL)`).Scan(&aborted, &released, &erased); err != nil || aborted != 1 || released != 1 || erased != 1 {
			t.Fatal("definitive signup refusal did not settle original native custody", aborted, released, erased, err)
		}
		return
	}
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != origin+"/social/complete" || users != 1 || accounts != 1 || mailboxes != 1 || sessions != 1 {
		t.Fatal("first account did not atomically create identity and session", callback.StatusCode, users, accounts, mailboxes, sessions)
	}
	var factors, policy int
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_mfa.factor_authorities WHERE version=1 AND active_factors=0 AND initialized_purpose='identity.oauth.callback'),(SELECT count(*) FROM authorization_subject_authorities WHERE version=1)`).Scan(&factors, &policy); err != nil || factors != 1 || policy != 1 {
		t.Fatal("signup did not establish native factor and authorization authority", factors, policy, err)
	}
	var createdUser string
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT a.user_id FROM identity.accounts a JOIN identity.identifiers i USING(tenant_id,user_id) WHERE a.provider='reference-oidc' AND a.subject='stable-provider-subject' AND i.kind='email' AND i.verified AND i.canonical_value='first-oidc@example.test'`).Scan(&createdUser); err != nil || createdUser == "" {
		t.Fatal("signup lost exact verified provider/email identity", err)
	}
	read, err := client.Get(endpoint + "/v1/session/get")
	if err != nil {
		t.Fatal(err)
	}
	defer read.Body.Close()
	var current struct {
		Authenticated bool
		Principal     *struct{ UserID string }
	}
	if read.StatusCode != 200 || json.NewDecoder(read.Body).Decode(&current) != nil || !current.Authenticated || current.Principal == nil || current.Principal.UserID != createdUser {
		t.Fatal("new provider session was not authorized", read.StatusCode)
	}
	replay, err := client.Get(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	replay.Body.Close()
	if replay.StatusCode != http.StatusSeeOther || len(replay.Cookies()) != 0 {
		t.Fatal("signup replay recreated session custody", replay.StatusCode)
	}
}
