//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// A form_post provider completes only at its form_post callback: every
// other mode, and a missing or doubled callback selection, is refused at
// composition.
func TestReferenceFormPostOptInRefusals(t *testing.T) {
	for _, reject := range []string{"link-start", "callback", "signin-token", "popup", "no-form-post"} {
		t.Run(reject, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCSignup: "form-post", socialOIDCFormPostReject: reject}, true)
		})
	}
}

// rejectReferenceFormPost breaks exactly one form_post composition rule.
func rejectReferenceFormPost(t *testing.T, c *reference.StoreConfiguration, reject string) {
	t.Helper()
	h := c.HTTPSocialOAuth
	switch reject {
	case "":
	case "link-start":
		h.LinkStart = true
	case "callback":
		h.Callback = true
	case "signin-token":
		h.SigninToken = true
	case "popup":
		h.Popup = true
	case "no-form-post":
		h.FormPost = false
	default:
		t.Fatal("unknown form_post refusal row", reject)
	}
}

// The existing-account path: the provider subject is already linked by the
// graph's query-mode journey, and a form_post provider with the same
// identity then signs that account in through SigninCompletionService.
func TestReferencePostgresConfiguredOIDCNativeFormPostSignin(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCNativeSignin: true, socialOIDCNativeMode: "form-post"}, true)
}

// An MFA-enrolled linked user signing in through form_post continues into
// the OAuth MFA challenge only when the completion hands it off
// (CallbackHandoff); without it the user is refused and nothing is sealed.
func TestReferencePostgresConfiguredOIDCNativeFormPostMFA(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCNativeSignin: true, socialOIDCNativeMode: "form-post-mfa", mfaEnrollment: true}, true)
}

func TestReferenceGenericOIDCFormPostFirstAccount(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCSignup: "form-post"}, true)
}

// TestReferenceGenericOIDCFormPostRefusalsHTTP runs the form_post first-account
// signin in its own graph, then refuses an expired front-channel token, so
// these starts stay inside the start admission budget.
func TestReferenceGenericOIDCFormPostRefusalsHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCSignup: "form-post-refusals"}, true)
}

// proveReferenceSocialFormPost drives a form_post signin over HTTPS. The
// provider's cross-site POST carries only the path-scoped frontchannel
// correlation cookie, never the Lax flow or device cookies, so the callback is
// sent with that cookie alone. Every refusal runs first on its own transaction; the
// successful first-account signin consumes the original flow last.
func proveReferenceSocialFormPost(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, deps reference.ReferenceDependencies, provider *referenceSocialOIDCIssuer, refusalsOnly bool) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path, body string, headers map[string]string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// flowBearer is the browser's Lax flow cookie value, the multi-use
	// bearer that must never reach the cross-site cookie.
	flowBearer := func(t *testing.T) string {
		t.Helper()
		u, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range jar.Cookies(u) {
			if strings.HasSuffix(cookie.Name, "identity_flow") && cookie.Value != "" {
				return cookie.Value
			}
		}
		t.Fatal("browser holds no flow cookie")
		return ""
	}
	var startBody []byte
	var flow struct{ FlowID string }
	// newFlow issues a fresh pre-auth flow for later starts: each flow admits
	// a bounded number of signin starts.
	newFlow := func() {
		t.Helper()
		preauth := post("/v1/session/preauth-issue", `{"method":"oauth","remember":false}`, nil)
		flow.FlowID = ""
		err := json.NewDecoder(preauth.Body).Decode(&flow)
		preauth.Body.Close()
		if preauth.StatusCode != 200 || err != nil || flow.FlowID == "" {
			t.Fatal("form_post preauth", preauth.StatusCode, err)
		}
		startBody, _ = json.Marshal(map[string]any{"flowID": flow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true})
	}
	newFlow()
	type started struct {
		transaction  string
		frontchannel *http.Cookie
		form         url.Values
	}
	// start begins one transaction and runs the provider page, returning the
	// form it would POST and the frontchannel cookie the start issued.
	start := func(key string) started {
		t.Helper()
		out := post("/v1/oauth/signin-start", string(startBody), map[string]string{"Idempotency-Key": key})
		var result struct{ RedirectURI, TransactionID string }
		err := json.NewDecoder(out.Body).Decode(&result)
		out.Body.Close()
		if out.StatusCode != 200 || err != nil || result.TransactionID == "" {
			t.Fatal("form_post start", key, out.StatusCode, err)
		}
		authorize, err := url.Parse(result.RedirectURI)
		if err != nil || authorize.Query().Get("response_mode") != "form_post" || authorize.Query().Get("redirect_uri") != origin+"/v1/oauth/callback/form-post" {
			t.Fatal("form_post start did not request form_post at its own callback")
		}
		var frontchannel *http.Cookie
		for _, cookie := range out.Cookies() {
			if cookie.Path == "/v1/oauth/callback/form-post" {
				frontchannel = cookie
			}
		}
		if frontchannel == nil || !frontchannel.Secure || !frontchannel.HttpOnly || frontchannel.SameSite != http.SameSiteNoneMode || frontchannel.Domain != "" || frontchannel.MaxAge <= 0 || frontchannel.MaxAge > 300 || frontchannel.Value == "" {
			t.Fatal("form_post start did not issue the path-scoped SameSite=None correlation cookie", frontchannel)
		}
		if frontchannel.Value == flowBearer(t) {
			t.Fatal("form_post start put the flow bearer in the cross-site cookie")
		}
		page, err := client.Get(result.RedirectURI)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(page.Body)
		page.Body.Close()
		form, parseErr := url.ParseQuery(string(raw))
		if err != nil || parseErr != nil || page.StatusCode != 200 {
			t.Fatal("provider form_post page", page.StatusCode, err, parseErr)
		}
		return started{transaction: result.TransactionID, frontchannel: frontchannel, form: form}
	}
	// callback POSTs the provider's form cross-site: provider Origin and only
	// the frontchannel cookie.
	callback := func(form url.Values, cookie *http.Cookie, senderOrigin string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/oauth/callback/form-post", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", senderOrigin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
		}
		bare := *base
		bare.CheckRedirect = client.CheckRedirect
		out, err := bare.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	refused := func(out *http.Response, status int, why string) {
		t.Helper()
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		for _, cookie := range out.Cookies() {
			if cookie.Value != "" {
				t.Fatal(why, "issued a cookie", cookie.Name)
			}
		}
		if out.StatusCode != status || out.Header.Get("Location") != "" {
			t.Fatal(why, out.StatusCode)
		}
	}
	closed := func(transaction string) bool {
		t.Helper()
		var erased bool
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=2 AND secrets_erased_at IS NOT NULL FROM identity_social.transactions WHERE transaction_id=$1`, transaction).Scan(&erased); err != nil {
			t.Fatal(err)
		}
		return erased
	}
	providerOrigin := provider.server.URL

	if !refusalsOnly {
		// Transport refusals leave the transaction intact.
		intact := start("form-post-transport")
		refused(callback(intact.form, nil, providerOrigin), http.StatusForbidden, "a callback without the frontchannel cookie was accepted")
		// A frontchannel cookie issued before the correlation held the flow
		// bearer: it is a definite refusal, not an outage.
		refused(callback(intact.form, &http.Cookie{Name: intact.frontchannel.Name, Value: flowBearer(t)}, providerOrigin), http.StatusForbidden, "a pre-correlation flow bearer cookie was accepted")
		// The same browser's correlation for another transaction does not
		// complete this one.
		foreign := start("form-post-foreign-transaction")
		refused(callback(intact.form, foreign.frontchannel, providerOrigin), http.StatusForbidden, "another transaction's correlation was accepted")
		if !socialTransactionIntact(t, ctx, deps, foreign.transaction) {
			t.Fatal("a foreign-correlation refusal consumed the other transaction")
		}
		refused(callback(intact.form, intact.frontchannel, "https://foreign.example"), http.StatusForbidden, "a foreign sender origin was accepted")
		refused(callback(intact.form, intact.frontchannel, origin), http.StatusForbidden, "the application's own origin was accepted as the provider")
		// Another browser B, with its own valid flow and frontchannel cookie,
		// cannot complete A's transaction by posting A's form.
		otherJar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		otherClient := client
		otherClient.Jar = otherJar
		otherPost := func(path, body string, headers map[string]string) *http.Response {
			t.Helper()
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
			for name, value := range headers {
				r.Header.Set(name, value)
			}
			out, err := otherClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		otherPreauth := otherPost("/v1/session/preauth-issue", `{"method":"oauth","remember":false}`, nil)
		var otherFlow struct{ FlowID string }
		err = json.NewDecoder(otherPreauth.Body).Decode(&otherFlow)
		otherPreauth.Body.Close()
		if otherPreauth.StatusCode != 200 || err != nil || otherFlow.FlowID == "" || otherFlow.FlowID == flow.FlowID {
			t.Fatal("second browser preauth", otherPreauth.StatusCode, err)
		}
		otherBody, _ := json.Marshal(map[string]any{"flowID": otherFlow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true})
		otherStart := otherPost("/v1/oauth/signin-start", string(otherBody), map[string]string{"Idempotency-Key": "form-post-other-browser"})
		otherStart.Body.Close()
		var otherCookie *http.Cookie
		for _, cookie := range otherStart.Cookies() {
			if cookie.Path == "/v1/oauth/callback/form-post" {
				otherCookie = cookie
			}
		}
		if otherStart.StatusCode != 200 || otherCookie == nil || otherCookie.Value == intact.frontchannel.Value {
			t.Fatal("second browser form_post start", otherStart.StatusCode)
		}
		refused(callback(intact.form, otherCookie, providerOrigin), http.StatusForbidden, "another browser's valid frontchannel cookie completed this browser's transaction")
		if !socialTransactionIntact(t, ctx, deps, intact.transaction) {
			t.Fatal("a transport refusal consumed the transaction")
		}

		// An unproven front-channel token is refused before any exchange and
		// closes its transaction.
		for name, edit := range map[string]func(map[string]any){
			"c_hash for another code": func(c map[string]any) { c["c_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" },
			"another nonce":           func(c map[string]any) { c["nonce"] = strings.Repeat("B", 43) },
			"another azp":             func(c map[string]any) { c["azp"] = "another-client" },
			"another audience":        func(c map[string]any) { c["aud"] = "another-client" },
		} {
			provider.formPostClaims.Store(&edit)
			before := provider.exchanges.Load()
			tx := start("form-post-" + strings.ReplaceAll(name, " ", "-"))
			provider.formPostClaims.Store(nil)
			refused(callback(tx.form, tx.frontchannel, providerOrigin), http.StatusForbidden, name+" was accepted")
			if provider.exchanges.Load() != before || !closed(tx.transaction) {
				t.Fatal(name, "exchanged the code or left the transaction open")
			}
		}

		// A front-channel subject the exchanged proof does not repeat is refused
		// after exchange.
		other := func(c map[string]any) { c["sub"] = "another-provider-subject" }
		provider.formPostClaims.Store(&other)
		mismatch := start("form-post-subject")
		provider.formPostClaims.Store(nil)
		before := provider.exchanges.Load()
		refused(callback(mismatch.form, mismatch.frontchannel, providerOrigin), http.StatusForbidden, "a subject mismatch between front channel and exchange was accepted")
		if provider.exchanges.Load() != before+1 || !closed(mismatch.transaction) {
			t.Fatal("subject mismatch did not exchange once and close")
		}

		// A provider denial closes the transaction and redirects to the error
		// callback without credentials.
		provider.denyAuthorization.Store(true)
		denied := start("form-post-denied")
		out := callback(denied.form, denied.frontchannel, providerOrigin)
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		if out.StatusCode != http.StatusSeeOther || out.Header.Get("Location") != origin+"/social/error" || !closed(denied.transaction) {
			t.Fatal("provider denial", out.StatusCode, out.Header.Get("Location"))
		}
		for _, cookie := range out.Cookies() {
			if cookie.Value != "" {
				t.Fatal("provider denial issued a cookie", cookie.Name)
			}
		}

	}
	var users int
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.users`).Scan(&users); err != nil || users != 0 {
		t.Fatal("a refused form_post created a user", users, err)
	}

	// The proved first-account signin.
	success := start("form-post-success")
	before := provider.exchanges.Load()
	out := callback(success.form, success.frontchannel, providerOrigin)
	_, _ = io.Copy(io.Discard, out.Body)
	out.Body.Close()
	sessionCookies, spent := 0, false
	for _, cookie := range out.Cookies() {
		switch {
		case cookie.Name == success.frontchannel.Name && cookie.Value == "" && cookie.Path == "/v1/oauth/callback/form-post":
			spent = true
		case cookie.Value != "" && cookie.Secure && cookie.Path == "/" && cookie.Domain == "":
			sessionCookies++
		}
	}
	if out.StatusCode != http.StatusSeeOther || out.Header.Get("Location") != origin+"/social/complete" || sessionCookies != 2 || !spent || provider.exchanges.Load() != before+1 {
		t.Fatal("form_post first-account signin did not deliver one session", out.StatusCode, out.Header.Get("Location"), sessionCookies, spent)
	}
	var accounts, sessions int
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.accounts WHERE provider='reference-oidc' AND subject='stable-provider-subject'),(SELECT count(*) FROM session_store.sessions)`).Scan(&users, &accounts, &sessions); err != nil || users != 1 || accounts != 1 || sessions != 1 {
		t.Fatal("form_post signin did not create exactly one identity and session", users, accounts, sessions, err)
	}
	// The same POST again delivers no credential.
	replay := callback(success.form, success.frontchannel, providerOrigin)
	_, _ = io.Copy(io.Discard, replay.Body)
	replay.Body.Close()
	for _, cookie := range replay.Cookies() {
		if cookie.Value != "" {
			t.Fatal("a replayed form_post issued a cookie", cookie.Name)
		}
	}
	// Like the query callback, a historical commit may redirect again but
	// never redelivers credentials, and creates nothing.
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM session_store.sessions)`).Scan(&users, &sessions); err != nil || users != 1 || sessions != 1 {
		t.Fatal("a replayed form_post created state", users, sessions, err)
	}

	if !refusalsOnly {
		return
	}
	// An expired front-channel token is refused before any exchange and closes
	// its transaction, like the other unproven tokens.
	newFlow()
	expired := func(c map[string]any) {
		c["iat"], c["exp"] = time.Now().Add(-10*time.Minute).Unix(), time.Now().Add(-5*time.Minute).Unix()
	}
	provider.formPostClaims.Store(&expired)
	stale := start("form-post-expired")
	provider.formPostClaims.Store(nil)
	beforeExpired := provider.exchanges.Load()
	refused(callback(stale.form, stale.frontchannel, providerOrigin), http.StatusForbidden, "an expired front-channel token was accepted")
	if provider.exchanges.Load() != beforeExpired || !closed(stale.transaction) {
		t.Fatal("an expired token exchanged the code or left the transaction open")
	}
}

// nativeFormPostProvider installs the form_post expansion and returns the
// graph's provider identity (same ID, version, issuer and client) in
// form_post mode, returning to its own callback route.
func nativeFormPostProvider(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, p *referenceSocialOIDCIssuer, origin string) oauth.Provider {
	t.Helper()
	steps, err := (oauthpg.FormPostMigrationSource{Schema: c.SocialOAuth.Schema, Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := d.PostgreSQL.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("form_post expansion", step.Version(), err)
		}
	}
	p.formPostRedirect = origin + "/v1/oauth/callback/form-post"
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "reference-oidc", Version: 1, Issuer: p.server.URL, AuthorizationEndpoint: p.server.URL + "/authorize", TokenEndpoint: p.server.URL + "/token", RedirectURI: p.formPostRedirect, ResponseMode: "form_post", ClientID: "reference-social-client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid", "profile"}, Algorithms: []string{"ES256"}, KeySet: p, HTTPClient: p.server.Client(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	return provider
}

// proveNativeSocialSigninFormPost signs the already-linked account in with a
// form_post callback: the provider's form, the original flow bearer and no
// device. A token the exchange contradicts is refused; the proved one issues
// one session for the linked user.
func proveNativeSocialSigninFormPost(t *testing.T, ctx context.Context, d reference.ReferenceDependencies, owner *oauthpg.SigninService, service *oauthpg.SigninCompletionService, r oauth.SigninStartRequest, start oauth.SigninStartResult, f *nativeSigninCompletionFixture) {
	t.Helper()
	if start.RedirectURI.Query().Get("response_mode") != "form_post" {
		t.Fatal("native form_post start did not request form_post")
	}
	client := *f.provider.server.Client()
	if start.FormPostCorrelation.Token() == "" || start.FormPostCorrelation.Token() == r.FlowCookie.Token() {
		t.Fatal("native form_post start returned no correlation distinct from the flow bearer")
	}
	// complete runs the provider page for one start and posts its form with
	// the given frontchannel cookie value.
	complete := func(redirect url.URL, frontchannel auth.BearerCredential) (oauth.SigninCallbackResult, error) {
		t.Helper()
		page, err := client.Get(redirect.String())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(page.Body)
		page.Body.Close()
		if err != nil || page.StatusCode != http.StatusOK {
			t.Fatal("provider form_post page", page.StatusCode, err)
		}
		callback, err := oauth.ParseFormPostCallback(ctx, string(raw), f.formPost.Profile())
		if err != nil {
			t.Fatal(err)
		}
		defer callback.Destroy()
		return service.FormPostCallback(ctx, oauth.FormPostCallbackRequest{Callback: callback, TenantID: r.TenantID, Correlation: frontchannel, Origin: r.Origin, Network: r.Network})
	}
	closed := func(transaction string) bool {
		t.Helper()
		var erased bool
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=2 AND secrets_erased_at IS NOT NULL FROM identity_social.transactions WHERE transaction_id=$1`, transaction).Scan(&erased); err != nil {
			t.Fatal(err)
		}
		return erased
	}
	// Refusals on the existing-account path, each on its own transaction of
	// the same flow: a token bound to another code is refused before any
	// exchange; a subject the exchange does not repeat is refused after it.
	for _, row := range []struct {
		name      string
		edit      func(map[string]any)
		exchanges int64
	}{
		{"c_hash for another code", func(c map[string]any) { c["c_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" }, 0},
		{"contradicting subject", func(c map[string]any) { c["sub"] = "another-provider-subject" }, 1},
	} {
		request := r
		key, err := identity.NewIdempotencyKey([]byte("native-form-post-" + strings.ReplaceAll(row.name, " ", "-")))
		if err != nil {
			t.Fatal(err)
		}
		request.IdempotencyKey = key
		refusedStart, err := owner.SigninStart(ctx, request)
		if err != nil {
			t.Fatal(row.name, "start", err)
		}
		edit := row.edit
		f.provider.formPostClaims.Store(&edit)
		before := f.provider.exchanges.Load()
		out, err := complete(refusedStart.RedirectURI, refusedStart.FormPostCorrelation)
		f.provider.formPostClaims.Store(nil)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || out.Session.Token != (session.Token{}) || f.provider.exchanges.Load() != before+row.exchanges || !closed(refusedStart.TransactionID) {
			t.Fatal(row.name, "was not a definite refusal that closes the transaction", err)
		}
	}
	// The browser proof is the transaction's correlation only. The flow
	// bearer, which a frontchannel cookie issued before the correlation held,
	// and another transaction's correlation are definite refusals before any
	// reservation, leaving the transaction to complete.
	before := f.provider.exchanges.Load()
	otherRequest := r
	otherKey, err := identity.NewIdempotencyKey([]byte("native-form-post-other-transaction"))
	if err != nil {
		t.Fatal(err)
	}
	otherRequest.IdempotencyKey = otherKey
	other, err := owner.SigninStart(ctx, otherRequest)
	if err != nil || other.TransactionID == start.TransactionID || other.FormPostCorrelation.Token() == start.FormPostCorrelation.Token() {
		t.Fatal("second native form_post start", err)
	}
	for name, frontchannel := range map[string]auth.BearerCredential{"flow bearer": r.FlowCookie, "another transaction's correlation": other.FormPostCorrelation} {
		out, err := complete(start.RedirectURI, frontchannel)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || out.Session.Token != (session.Token{}) || f.provider.exchanges.Load() != before || closed(start.TransactionID) {
			t.Fatal(name, "was not a definite refusal that leaves the transaction intact", err)
		}
	}
	out, err := complete(start.RedirectURI, start.FormPostCorrelation)
	if err != nil || out.Session.Token == (session.Token{}) || out.CSRFToken == (session.CSRFToken{}) || out.Session.Replayed || f.provider.exchanges.Load() != before+1 {
		t.Fatal("existing-account form_post signin did not issue one session", err)
	}
	identityResult, ok := out.Outcome.Identity()
	if !ok || identityResult.UserID != f.user || identityResult.ProviderSubject != "stable-provider-subject" {
		t.Fatal("form_post signin selected another account")
	}
	var sessions int
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_social.transactions WHERE transaction_id=$1 AND response_mode='form_post' AND version=2`, start.TransactionID).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatal("form_post transaction was not stored and consumed as form_post", err)
	}
}

// proveReferenceFormPostInterruptedMigration models a deployment interrupted
// between the two form_post history versions: version 1 is recorded and its
// constraint exists, version 2 is pending. The graph must report the pending
// step as required, not as a collision with an unmanaged constraint, and the
// original runner must then apply version 2.
func proveReferenceFormPostInterruptedMigration(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool, schema string) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/oauth/postgres"}}
	status := func() reference.MigrationCompatibility {
		t.Helper()
		check, err := stores.ReferenceMigrationCheck(ctx, request)
		if err != nil || len(check.Statuses) != 1 {
			t.Fatal("form_post migration check", err, check.Statuses)
		}
		return check.Statuses[0].Compatibility
	}
	if got := status(); got != reference.MigrationCompatible {
		t.Fatal("installed form_post history not compatible", got)
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM public.golib_migrations_identity_social_form_post WHERE version=2`); err != nil {
		t.Fatal(err)
	}
	var present bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='transactions_response_mode_form_post_check' AND conrelid=($1||'.transactions')::regclass)`, schema).Scan(&present); err != nil || !present {
		t.Fatal("interrupted fixture lost the version 1 constraint", err)
	}
	if got := status(); got != reference.MigrationRequired {
		t.Fatal("an interrupted form_post expansion is not a pending step", got)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_social_form_post")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(oauthpg.FormPostMigrationSource{Schema: schema, Version: 1}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("the pending validation step did not apply", err)
	}
	if got := status(); got != reference.MigrationCompatible {
		t.Fatal("resumed form_post history not compatible", got)
	}
}

// proveNativeSocialSigninFormPostMFA proves through real PostgreSQL that a
// form_post signin of the enrolled linked user refuses and seals nothing
// without CallbackHandoff, and with it commits the challenge and its
// continuation, whose bearer the HTTP owner hands off.
func proveNativeSocialSigninFormPostMFA(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, plain *oauthpg.SigninCompletionService, r oauth.SigninStartRequest, f *nativeSigninCompletionFixture) {
	t.Helper()
	db := d.PostgreSQL.Raw()
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = c.PasswordSignin.Native.Profile.Audience
	issuer.Crypto.Limits.MaxCaveats = 16
	config := oauthpg.SigninMFAConfig{AllowedMethods: []string{"totp"}, Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: r.Origin, Issuer: issuer, Custody: c.PasswordSignup.Preparation}
	refusing, err := plain.WithMFA(config)
	if err != nil {
		t.Fatal(err)
	}
	config.CallbackHandoff = true
	handing, err := plain.WithMFA(config)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := (mfapg.OAuthContinuationMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[len(steps)-2:] {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("OAuth continuation origin", err)
		}
	}
	if err := handing.CheckMFAReadiness(ctx); err != nil {
		t.Fatal("readiness refused the installed OAuth origin", err)
	}
	seedOAuthMFATOTP(t, ctx, c, d, f.user)
	client := *f.provider.server.Client()
	signin := func(service *oauthpg.SigninCompletionService, key string) (oauth.SigninCallbackResult, error) {
		t.Helper()
		request := r
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		start, err := owner.SigninStart(ctx, request)
		if err != nil || start.RedirectURI.Query().Get("response_mode") != "form_post" {
			t.Fatal("native form_post start", err)
		}
		page, err := client.Get(start.RedirectURI.String())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(page.Body)
		_ = page.Body.Close()
		if err != nil || page.StatusCode != http.StatusOK {
			t.Fatal("provider form_post page", page.StatusCode, err)
		}
		callback, err := oauth.ParseFormPostCallback(ctx, string(raw), f.formPost.Profile())
		if err != nil {
			t.Fatal(err)
		}
		defer callback.Destroy()
		return service.FormPostCallback(ctx, oauth.FormPostCallbackRequest{Callback: callback, TenantID: r.TenantID, Correlation: start.FormPostCorrelation, Origin: r.Origin, Network: r.Network})
	}
	continuations := func(command identity.CommandID) int {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1 AND origin_purpose='identity.oauth.callback' AND origin_command_id=$2`, string(r.TenantID), raw).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	out, err := signin(refusing, "native-form-post-mfa-refused")
	if err == nil || out.MFA != nil || out.Session.Token != (session.Token{}) || out.Session.CommandID == "" || continuations(out.Session.CommandID) != 0 {
		t.Fatal("form_post without CallbackHandoff sealed a challenge or issued a session", err, out.MFA != nil)
	}
	out, err = signin(handing, "native-form-post-mfa-handoff")
	if err != nil || out.MFA == nil || out.MFA.Replayed || out.Session.Token != (session.Token{}) || continuations(out.MFA.SigninCommandID) != 1 || !slices.Equal(out.MFA.Methods, []string{"totp"}) {
		t.Fatal("form_post with CallbackHandoff did not commit the challenge and its continuation", err, out.MFA != nil)
	}
}
