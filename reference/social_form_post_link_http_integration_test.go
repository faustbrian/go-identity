//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// A form_post provider links a signed-in account over the configured public
// HTTPS server: link-start issues the frontchannel correlation, the
// provider's cross-site POST is sealed into the result cookie, and the
// session-bearing GET completes the unchanged explicit link. Each of the
// option-B conditions has a deny row.
func TestReferencePostgresConfiguredOIDCFormPostLinkHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCFormPostLinkHTTP: true}, true)
}

// configureReferenceSocialFormPostLink selects the graph's provider in
// form_post mode with signin-start, link-start, the form-post callback and
// the form_post link callback.
func configureReferenceSocialFormPostLink(t *testing.T, c *reference.StoreConfiguration, p *referenceSocialOIDCIssuer) {
	t.Helper()
	configureReferenceSocialSigninHTTP(t, c)
	p.formPostRedirect = strings.TrimSuffix(p.redirect, "/v1/oauth/callback") + "/v1/oauth/callback/form-post"
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "reference-oidc", Version: 1, Issuer: p.server.URL, AuthorizationEndpoint: p.server.URL + "/authorize", TokenEndpoint: p.server.URL + "/token", RedirectURI: p.formPostRedirect, ResponseMode: "form_post", ClientID: "reference-social-client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid", "profile"}, Algorithms: []string{"ES256"}, KeySet: p, HTTPClient: p.server.Client(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	c.SocialOAuth.Providers = []oauth.Provider{provider}
	h := c.HTTPSocialOAuth
	h.LinkStart, h.SigninStart, h.Callback, h.FormPost = true, true, true, true
}

func proveReferenceSocialFormPostLinkHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, c reference.StoreConfiguration, d reference.ReferenceDependencies, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), second func() ([]*http.Cookie, string)) {
	t.Helper()
	const resultCookie = "__Secure-identity_oauth_link_result"
	providerOrigin := provider.server.URL
	target, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	browser := func(session []*http.Cookie) *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		jar.SetCookies(target, session)
		client := *base
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &client
	}
	owner := browser(cookies)
	sessionValue := ""
	for _, cookie := range cookies {
		if cookie.Value != "" && cookie.HttpOnly {
			sessionValue = cookie.Value
		}
	}
	if sessionValue == "" {
		t.Fatal("the password session cookie is missing")
	}
	type started struct {
		transaction  string
		frontchannel *http.Cookie
		raw          string
	}
	start := func(client *http.Client, synchronizer, key string, edit func(map[string]any)) started {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true})
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/account/link-start", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", synchronizer)
		r.Header.Set("Idempotency-Key", key)
		out, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ RedirectURI, TransactionID string }
		err = json.NewDecoder(out.Body).Decode(&result)
		out.Body.Close()
		if out.StatusCode != http.StatusOK || err != nil || result.TransactionID == "" {
			t.Fatal("form_post link start", key, out.StatusCode, err)
		}
		authorize, err := url.Parse(result.RedirectURI)
		if err != nil || authorize.Query().Get("response_mode") != "form_post" || authorize.Query().Get("redirect_uri") != origin+"/v1/oauth/callback/form-post" {
			t.Fatal("form_post link start did not request form_post at its own callback")
		}
		var frontchannel *http.Cookie
		for _, cookie := range out.Cookies() {
			if cookie.Path == "/v1/oauth/callback/form-post" {
				frontchannel = cookie
			}
		}
		if frontchannel == nil || !frontchannel.Secure || !frontchannel.HttpOnly || frontchannel.SameSite != http.SameSiteNoneMode || frontchannel.Domain != "" || frontchannel.MaxAge <= 0 || frontchannel.MaxAge > 300 || frontchannel.Value == "" || frontchannel.Value == sessionValue {
			t.Fatal("form_post link start did not issue its own path-scoped correlation cookie", frontchannel)
		}
		if edit != nil {
			provider.formPostClaims.Store(&edit)
			defer provider.formPostClaims.Store(nil)
		}
		page, err := provider.server.Client().Get(result.RedirectURI)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(page.Body)
		page.Body.Close()
		if err != nil || page.StatusCode != http.StatusOK {
			t.Fatal("provider form_post page", page.StatusCode, err)
		}
		return started{transaction: result.TransactionID, frontchannel: frontchannel, raw: string(raw)}
	}
	// post is the provider's cross-site form POST: provider Origin and only
	// the frontchannel cookie, never the Lax session cookie.
	post := func(raw string, frontchannel *http.Cookie) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/oauth/callback/form-post", strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", providerOrigin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if frontchannel != nil {
			r.AddCookie(&http.Cookie{Name: frontchannel.Name, Value: frontchannel.Value})
		}
		bare := *base
		bare.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		out, err := bare.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		return out
	}
	// complete is the browser's GET after the 303, with its session cookie
	// and the result cookie.
	complete := func(client *http.Client, result string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/v1/oauth/callback", nil)
		if err != nil {
			t.Fatal(err)
		}
		if result != "" {
			r.AddCookie(&http.Cookie{Name: resultCookie, Value: result})
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		return out
	}
	refusedPost := func(out *http.Response, why string) {
		t.Helper()
		for _, cookie := range out.Cookies() {
			if cookie.Value != "" {
				t.Fatal(why, "issued a cookie", cookie.Name)
			}
		}
		if out.StatusCode != http.StatusForbidden || out.Header.Get("Location") != "" {
			t.Fatal(why, out.StatusCode)
		}
	}
	// cleared reports that a GET response deletes exactly the result cookie,
	// with no-store and no referrer.
	cleared := func(out *http.Response) bool {
		deleted := false
		for _, cookie := range out.Cookies() {
			if cookie.Name != resultCookie || cookie.Value != "" || cookie.MaxAge >= 0 || cookie.Path != "/v1/oauth/callback" {
				return false
			}
			deleted = true
		}
		return deleted && out.Header.Get("Referrer-Policy") == "no-referrer" && out.Header.Get("Cache-Control") == "no-store"
	}
	refusedGet := func(out *http.Response, why string) {
		t.Helper()
		if out.StatusCode != http.StatusForbidden || out.Header.Get("Location") != "" || !cleared(out) {
			t.Fatal(why, out.StatusCode, out.Header)
		}
	}
	// seal posts a started transaction's form with its own correlation and
	// returns the result cookie value.
	seal := func(s started) string {
		t.Helper()
		out := post(s.raw, s.frontchannel)
		var value string
		spent := false
		for _, cookie := range out.Cookies() {
			switch {
			case cookie.Name == resultCookie && cookie.Value != "":
				if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/v1/oauth/callback" || cookie.Domain != "" || cookie.MaxAge <= 0 || cookie.MaxAge > 60 {
					t.Fatal("the result cookie lost its attributes", cookie)
				}
				value = cookie.Value
			case cookie.Name == s.frontchannel.Name && cookie.Value == "" && cookie.Path == "/v1/oauth/callback/form-post":
				spent = true
			default:
				t.Fatal("the form-post link 303 set another cookie", cookie.Name)
			}
		}
		if out.StatusCode != http.StatusSeeOther || out.Header.Get("Location") != origin+"/v1/oauth/callback" || value == "" || !spent || out.Header.Get("Referrer-Policy") != "no-referrer" || out.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("the form-post link was not sealed into a 303", out.StatusCode, out.Header.Get("Location"))
		}
		return value
	}
	transaction := func(id string) (received, closed bool) {
		t.Helper()
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT form_post_received_at IS NOT NULL, secrets_erased_at IS NOT NULL FROM identity_social.transactions WHERE transaction_id=$1 AND operation='identity.account.link-start' AND response_mode='form_post'`, id).Scan(&received, &closed); err != nil {
			t.Fatal(err)
		}
		return received, closed
	}
	accounts := func(owner identity.UserID) int {
		t.Helper()
		var count int
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.accounts WHERE user_id=$1 AND provider='reference-oidc'`, string(owner)).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	a := start(owner, csrf, "form-post-link-a", nil)
	// Condition 2: the POST verifies the transaction's own one-use
	// correlation before sealing: none, the session bearer, or another link
	// transaction's correlation is refused without a receipt.
	b := start(owner, csrf, "form-post-link-b", nil)
	refusedPost(post(a.raw, nil), "a POST without the frontchannel cookie")
	refusedPost(post(a.raw, &http.Cookie{Name: a.frontchannel.Name, Value: sessionValue}), "the session bearer as the correlation")
	refusedPost(post(a.raw, b.frontchannel), "another link transaction's correlation")
	if received, closed := transaction(a.transaction); received || closed {
		t.Fatal("a refused POST recorded a receipt or closed the transaction")
	}
	sealedA := seal(a)
	if received, _ := transaction(a.transaction); !received {
		t.Fatal("the sealed POST recorded no receipt")
	}
	// Replayed POST: the receipt is one-use.
	refusedPost(post(a.raw, a.frontchannel), "a replayed form-post POST")

	// Condition 3: the live result presented by another user's session, or
	// by another session of the same user, is refused without an exchange
	// and without spending the owner's transaction: the owner completes the
	// same result below.
	otherCookies, _ := second()
	other := browser(otherCookies)
	sameUser, _ := fresh()
	exchanges := provider.exchanges.Load()
	refusedGet(complete(other, sealedA), "another user's session presenting the live result")
	refusedGet(complete(browser(sameUser), sealedA), "another session of the same user presenting the live result")
	if received, closed := transaction(a.transaction); !received || closed || accounts(user) != 0 || provider.exchanges.Load() != exchanges {
		t.Fatal("a foreign presentation spent or linked the owner's transaction")
	}
	// A GET without the result cookie is refused.
	refusedGet(complete(owner, ""), "a GET without the result cookie")

	// Conditions 1 and 4: results sealed under the configured keys with an
	// expired deadline, a signin purpose, or the signin AAD are refused;
	// the live result then still completes.
	n := c.SocialOAuth
	keys, err := keyring.New(n.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	envelopes, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	craft := func(purpose, aadPurpose string, expires time.Time, raw string) string {
		t.Helper()
		plain, err := json.Marshal(struct {
			Schema      uint8
			Purpose     string
			Transaction string
			ExpiresAt   time.Time
			Raw         string
		}{1, purpose, a.transaction, expires.UTC().Truncate(time.Second), raw})
		if err != nil {
			t.Fatal(err)
		}
		aad, err := envelope.NewContext(map[string]string{"profile": "identity-oauth-form-post-link-result-v1", "tenant": string(otpTenant), "provider": "reference-oidc", "purpose": aadPurpose})
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: n.CurrentEnvelopeKey, Context: aad})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := sealed.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(wire)
	}
	for name, result := range map[string]string{
		"an expired result":       craft("link", "link", time.Now().Add(-time.Second), a.raw),
		"a signin purpose result": craft("signin", "link", time.Now().Add(time.Minute), a.raw),
		"a signin AAD result":     craft("link", "signin", time.Now().Add(time.Minute), a.raw),
	} {
		refusedGet(complete(owner, result), name)
	}
	if _, closed := transaction(a.transaction); closed || accounts(user) != 0 {
		t.Fatal("a refused result closed the transaction or linked")
	}

	// The owner's session completes the sealed link once, after every
	// foreign presentation above.
	before := provider.exchanges.Load()
	linked := complete(owner, sealedA)
	if linked.StatusCode != http.StatusSeeOther || linked.Header.Get("Location") != origin+"/social/complete" || !cleared(linked) || accounts(user) != 1 || provider.exchanges.Load() != before+1 {
		t.Fatal("the sealed form_post link did not complete", linked.StatusCode, linked.Header.Get("Location"))
	}
	if received, closed := transaction(a.transaction); !received || !closed {
		t.Fatal("the linked transaction was not closed")
	}
	// Condition 1: the result is consumed with the transaction. Presenting it
	// again replays the committed outcome without another exchange or link.
	replayed := complete(owner, sealedA)
	if replayed.StatusCode != http.StatusSeeOther || replayed.Header.Get("Location") != origin+"/social/complete" || !cleared(replayed) || accounts(user) != 1 || provider.exchanges.Load() != before+1 {
		t.Fatal("a replayed result changed the committed link", replayed.StatusCode)
	}
	// The replay is only for the starting session: another user's session,
	// or another session of the same user, is refused.
	refusedGet(complete(other, sealedA), "another user's session replaying the committed result")
	refusedGet(complete(browser(sameUser), sealedA), "another session of the same user replaying the committed result")
	if accounts(user) != 1 || provider.exchanges.Load() != before+1 {
		t.Fatal("a refused replay changed the committed link")
	}
}

// The same form_post graph with OAuth MFA (DEVELOP-9363): after the user
// links the form_post provider and enrolls TOTP, a form_post signin hands
// the challenge off exactly like the redirect callback.
func TestReferencePostgresConfiguredOIDCFormPostMFAHandoffHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCFormPostLinkHTTP: true, socialOIDCFormPostMFA: true, mfaEnrollment: true}, true)
}

// startFormPostMFAHandoff runs one form_post signin of the enrolled user up
// to the handoff: the provider's cross-site POST answers a 303 carrying the
// continuation, the bearer only in the handoff cookie, and spends the
// frontchannel cookie. The browser's jar then holds the handoff cookie the
// 303 set. post replays the provider's POST.
func startFormPostMFAHandoff(t *testing.T, base *http.Client, endpoint, origin, callback, key string, provider *referenceSocialOIDCIssuer, sessions func() int, before int) (*referencePopupBrowser, url.Values, *http.Cookie, func() *http.Response) {
	t.Helper()
	b := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	start := b.post("/v1/oauth/signin-start", origin, map[string]any{"flowID": b.flowID, "provider": "reference-oidc", "callback": callback, "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}, map[string]string{"Idempotency-Key": key})
	var started struct{ RedirectURI string }
	err := json.NewDecoder(start.Body).Decode(&started)
	_ = start.Body.Close()
	var frontchannel *http.Cookie
	for _, cookie := range start.Cookies() {
		if cookie.Path == "/v1/oauth/callback/form-post" {
			frontchannel = cookie
		}
	}
	if start.StatusCode != http.StatusOK || err != nil || started.RedirectURI == "" || frontchannel == nil {
		t.Fatal("form_post signin start failed", start.StatusCode, err)
	}
	page := b.get(started.RedirectURI)
	raw, err := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if err != nil || page.StatusCode != http.StatusOK {
		t.Fatal("provider form_post page", page.StatusCode, err)
	}
	post := func() *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint+"/v1/oauth/callback/form-post", strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", provider.server.URL)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: frontchannel.Name, Value: frontchannel.Value})
		bare := *base
		bare.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		out, err := bare.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, out.Body)
		_ = out.Body.Close()
		return out
	}
	landed := post()
	target, err := url.Parse(landed.Header.Get("Location"))
	if landed.StatusCode != http.StatusSeeOther || err != nil || target.String() == "" {
		t.Fatal("the form_post callback did not hand the challenge off", landed.StatusCode)
	}
	q := target.Query()
	if strings.Split(target.String(), "?")[0] != callback || q.Get("status") != "mfa_required" || q.Get("challengeID") == "" || q.Get("challengeMethods") != "recovery-code totp" || q.Get("challengeExpiresAt") == "" || sessions() != before {
		t.Fatal("the form_post handoff redirect lost the continuation or issued a session", target.String())
	}
	var handoff *http.Cookie
	spent := false
	for _, cookie := range landed.Cookies() {
		switch {
		case cookie.Name == "__Secure-identity_mfa_handoff":
			handoff = cookie
		case cookie.Name == frontchannel.Name && cookie.Value == "":
			spent = true
		case cookie.Value != "":
			t.Fatal("the form_post handoff issued another cookie", cookie.Name)
		}
	}
	if handoff == nil || handoff.Value == "" || handoff.Path != "/v1/mfa" || handoff.Domain != "" || !handoff.Secure || !handoff.HttpOnly || handoff.SameSite != http.SameSiteLaxMode || handoff.MaxAge < 1 || handoff.MaxAge > 300 || strings.Contains(target.String(), handoff.Value) || !spent {
		t.Fatal("the form_post handoff cookie is missing or weakened, or the correlation was not spent", handoff)
	}
	// The provider's POST reached the server without the browser's jar; the
	// browser then holds the handoff cookie the 303 set.
	mfaPath, err := url.Parse(endpoint + "/v1/mfa")
	if err != nil {
		t.Fatal(err)
	}
	b.client.Jar.SetCookies(mfaPath, []*http.Cookie{{Name: handoff.Name, Value: handoff.Value, Path: "/v1/mfa", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}})
	return b, q, handoff, post
}

// proveFormPostMFAHandoffHTTP signs the linked, enrolled user in through
// the form_post callback: the provider's cross-site POST answers a 303 to
// the app callback carrying status=mfa_required and the continuation, the
// bearer only in the Secure HttpOnly Lax handoff cookie scoped to /v1/mfa,
// and spends the frontchannel cookie. A replayed POST hands off no second
// bearer; another browser is refused; the flow's browser completes with
// TOTP from the handoff cookie, which the sign-in clears. A second form_post
// signin then completes with a recovery code from its handoff cookie.
func proveFormPostMFAHandoffHTTP(t *testing.T, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, factor mfa.FactorID, secret []byte, recoveryCode string, d reference.ReferenceDependencies) {
	t.Helper()
	callback := origin + "/social/complete"
	sessions := func() int {
		t.Helper()
		var n int
		if err := d.PostgreSQL.Raw().QueryRow(t.Context(), `SELECT count(*) FROM session_store.sessions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := sessions()
	b, q, _, post := startFormPostMFAHandoff(t, base, endpoint, origin, callback, "reference-form-post-mfa", provider, sessions, before)
	// Replaying the provider's POST hands off no second bearer.
	again := post()
	for _, cookie := range again.Cookies() {
		if cookie.Name == "__Secure-identity_mfa_handoff" && cookie.Value != "" {
			t.Fatal("a replayed form_post callback handed off a second bearer")
		}
	}
	if sessions() != before {
		t.Fatal("a replayed form_post callback issued a session")
	}
	code := unspentTOTPCode(t, d, factor, secret)
	verify := func(browser *referencePopupBrowser, command string) *http.Response {
		t.Helper()
		return browser.post("/v1/mfa/totp-verify", origin, map[string]any{"commandID": command, "preAuthID": b.flowID, "challengeID": q.Get("challengeID"), "factorID": string(factor), "code": code, "callbackURL": callback, "trustDevice": false}, map[string]string{"X-MFA-Variant": "oauth"})
	}
	other := newReferencePopupBrowser(t, t.Context(), base, endpoint, origin)
	crossed := verify(other, "FRUVFRUVFRUVFRUVFRUVFQ")
	_ = crossed.Body.Close()
	if crossed.StatusCode == http.StatusOK || sessions() != before {
		t.Fatal("another browser completed the form_post MFA continuation", crossed.StatusCode)
	}
	done := verify(b, "FhYWFhYWFhYWFhYWFhYWFg")
	doneWire, err := io.ReadAll(done.Body)
	_ = done.Body.Close()
	var signed struct{ SignedIn bool }
	if err != nil || done.StatusCode != http.StatusOK || json.Unmarshal(doneWire, &signed) != nil || !signed.SignedIn || sessions() != before+1 {
		t.Fatal("the form_post browser did not complete its MFA continuation from the handoff cookie", done.StatusCode, string(doneWire))
	}
	cleared := false
	for _, set := range done.Header.Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(set, "__Secure-identity_mfa_handoff=;") && strings.Contains(set, "Max-Age=0")
	}
	if !cleared {
		t.Fatal("the sign-in did not clear the handoff cookie")
	}
	recovering, rq, recoveringHandoff, _ := startFormPostMFAHandoff(t, base, endpoint, origin, callback, "reference-form-post-mfa-recovery", provider, sessions, before+1)
	completeMFAHandoffWithRecoveryCode(t, recovering, origin, callback, rq, recoveringHandoff, recoveryCode, sessions, before+1)
}
