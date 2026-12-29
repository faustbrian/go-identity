//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferenceGenericOIDCFirstAccount(t *testing.T) {
	for _, mode := range []string{"verified", "unverified", "existing-subject", "existing-email", "form-post-existing-subject"} {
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
	if strings.HasPrefix(mode, "form-post") {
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
	key := "first-oidc-signup"
	post := func(path, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if path == "/v1/oauth/signin-start" {
			r.Header.Set("Idempotency-Key", key)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	run := func() (*http.Response, string) {
		t.Helper()
		preauth := post("/v1/session/preauth-issue", `{"method":"oauth","remember":false}`)
		var flow struct{ FlowID string }
		err := json.NewDecoder(preauth.Body).Decode(&flow)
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
		return callback, callbackURL
	}
	if strings.HasPrefix(mode, "form-post-existing-") {
		formPost := func() (*http.Response, string) {
			t.Helper()
			return referenceSocialSignupFormPost(t, ctx, &client, post, endpoint, origin, provider[0]), ""
		}
		proveReferenceSocialSignupOccupied(t, ctx, deps, strings.TrimPrefix(mode, "form-post-"), provider[0], formPost, func(next string) { key = next })
		return
	}
	if strings.HasPrefix(mode, "existing-") {
		proveReferenceSocialSignupOccupied(t, ctx, deps, mode, provider[0], run, func(next string) { key = next })
		return
	}
	callback, callbackURL := run()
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

// proveReferenceSocialSignupOccupied signs up the first account, then has a
// second provider signin present an occupied identity: the same provider
// subject with another email, or another subject with the same verified
// email. Signup never selects or links an existing user, and the refusal
// must not reveal that the account exists: it is the same 403 "denied" as
// every other definite signup refusal, with no cookie or session, and the
// callback's original custody settles as a definite refusal.
func proveReferenceSocialSignupOccupied(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, mode string, p *referenceSocialOIDCIssuer,
	run func() (*http.Response, string), key func(string),
) {
	t.Helper()
	first, _ := run()
	first.Body.Close()
	if first.StatusCode != http.StatusSeeOther {
		t.Fatal("the first account was not created", first.StatusCode)
	}
	switch mode {
	case "existing-subject":
		p.signupEmail = "second-oidc@example.test"
	case "existing-email":
		subject := "another-provider-subject"
		p.authorizeSubject.Store(&subject)
	default:
		t.Fatal("unknown occupied signup row", mode)
	}
	type footprint struct{ users, accounts, mailboxes, sessions, aborted, released int }
	observe := func() footprint {
		t.Helper()
		var f footprint
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts),
 (SELECT count(*) FROM identity.identifiers WHERE kind='email' AND verified),(SELECT count(*) FROM session_store.sessions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.oauth.callback' AND state='aborted'),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.oauth.callback' AND state='released' AND uses=0)`).
			Scan(&f.users, &f.accounts, &f.mailboxes, &f.sessions, &f.aborted, &f.released); err != nil {
			t.Fatal(err)
		}
		return f
	}
	before := observe()
	key("occupied-oidc-signup")
	callback, _ := run()
	var refusal struct{ Error string }
	err := json.NewDecoder(callback.Body).Decode(&refusal)
	callback.Body.Close()
	after := observe()
	want := before
	want.aborted, want.released = before.aborted+1, before.released+1
	if err != nil || callback.StatusCode != http.StatusForbidden || refusal.Error != "denied" || len(callback.Cookies()) != 0 || after != want {
		t.Fatal("an occupied signup identity was not denied without disclosure or local authority", callback.StatusCode, refusal.Error, before, after, err)
	}
	// The refusal is recorded as a denial, not a conflict: the callback
	// command aborts with the denied terminal class and its audit record is
	// a denied handle_callback.
	var class string
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT terminal_class FROM identity.commands WHERE purpose='identity.oauth.callback' AND state='aborted' ORDER BY created_at DESC LIMIT 1`).Scan(&class); err != nil || class != "denied" {
		t.Fatal("the occupied signup refusal did not abort as denied", class, err)
	}
	var wire []byte
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE action='identity.oauth.handle_callback' ORDER BY occurred_at DESC LIMIT 1`).Scan(&wire); err != nil {
		t.Fatal("read the occupied signup refusal audit", err)
	}
	record, err := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
	if err != nil || record.Outcome() != audit.OutcomeDenied || record.ReasonCode() != "not_authorized" {
		t.Fatal("the occupied signup refusal was not audited as denied", err)
	}
}

// referenceSocialSignupFormPost runs one form_post signin: start, the
// provider page, and the provider's cross-site POST to the form_post callback
// carrying only the frontchannel cookie.
func referenceSocialSignupFormPost(t *testing.T, ctx context.Context, client *http.Client, post func(string, string) *http.Response,
	endpoint, origin string, p *referenceSocialOIDCIssuer,
) *http.Response {
	t.Helper()
	preauth := post("/v1/session/preauth-issue", `{"method":"oauth","remember":false}`)
	var flow struct{ FlowID string }
	err := json.NewDecoder(preauth.Body).Decode(&flow)
	preauth.Body.Close()
	if preauth.StatusCode != 200 || err != nil || flow.FlowID == "" {
		t.Fatal("form_post signup preauth", preauth.StatusCode, err)
	}
	body, _ := json.Marshal(map[string]any{"flowID": flow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true})
	start := post("/v1/oauth/signin-start", string(body))
	var initiated struct{ RedirectURI string }
	err = json.NewDecoder(start.Body).Decode(&initiated)
	start.Body.Close()
	var frontchannel *http.Cookie
	for _, cookie := range start.Cookies() {
		if cookie.Path == "/v1/oauth/callback/form-post" {
			frontchannel = cookie
		}
	}
	if start.StatusCode != 200 || err != nil || initiated.RedirectURI == "" || frontchannel == nil {
		t.Fatal("form_post signup start", start.StatusCode, err)
	}
	page, err := client.Get(initiated.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(page.Body)
	page.Body.Close()
	form, parseErr := url.ParseQuery(string(raw))
	if err != nil || parseErr != nil || page.StatusCode != 200 {
		t.Fatal("provider form_post page", page.StatusCode, err, parseErr)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/oauth/callback/form-post", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", p.server.URL)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: frontchannel.Name, Value: frontchannel.Value})
	bare := http.Client{Transport: client.Transport, CheckRedirect: client.CheckRedirect, Timeout: client.Timeout}
	out, err := bare.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
