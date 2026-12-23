//go:build integration

package reference_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresConfiguredOIDCPopupSigninHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPPopup: true}, true)
}

func TestReferencePostgresConfiguredOIDCPopupRefusalsHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPPopup: true, socialOIDCPopupRefusals: true}, true)
}

func TestReferencePostgresConfiguredOIDCNativePopupSignin(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCNativeSignin: true, socialOIDCNativeMode: "popup"}, true)
}

func TestReferencePopupOptInRefusals(t *testing.T) {
	for _, reject := range []string{"no-start", "signup"} {
		t.Run(reject, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPPopup: true, socialOIDCPopupReject: reject}, true)
		})
	}
}

var referencePopupPage = regexp.MustCompile(`^<!DOCTYPE html>.*<script type="application/json" id="identity-popup-result">([^<]*)</script><script>([^<]*)</script></body></html>$`)

// referencePopupBrowser is one opener window and its popup, sharing the
// browser's cookie jar, as a real popup does.
type referencePopupBrowser struct {
	t                *testing.T
	ctx              context.Context
	client           http.Client
	endpoint, origin string
	flowID           string
}

func newReferencePopupBrowser(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string) *referencePopupBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &referencePopupBrowser{t: t, ctx: ctx, client: *base, endpoint: endpoint, origin: origin}
	b.client.Jar = jar
	b.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	out := b.post("/v1/session/preauth-issue", origin, map[string]any{"method": "oauth", "remember": false}, nil)
	var flow struct {
		FlowID string `json:"flowID"`
	}
	err = json.NewDecoder(out.Body).Decode(&flow)
	out.Body.Close()
	if out.StatusCode != http.StatusOK || err != nil || flow.FlowID == "" {
		t.Fatal("public OAuth original browser issuance failed", out.StatusCode, err)
	}
	b.flowID = flow.FlowID
	return b
}

func (b *referencePopupBrowser) post(path, requestOrigin string, body any, headers map[string]string) *http.Response {
	b.t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		b.t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(b.ctx, http.MethodPost, b.endpoint+path, strings.NewReader(string(encoded)))
	if err != nil {
		b.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", requestOrigin)
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	out, err := b.client.Do(r)
	if err != nil {
		b.t.Fatal("configured OAuth public request", err)
	}
	return out
}

func (b *referencePopupBrowser) get(target string) *http.Response {
	b.t.Helper()
	r, err := http.NewRequestWithContext(b.ctx, http.MethodGet, target, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	out, err := b.client.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// referencePopupStart is one popup transaction as its opener holds it.
type referencePopupStart struct {
	ack, commitment                     string
	redirectURI, channel, transactionID string
}

func newReferencePopupAcknowledgement(t *testing.T) (string, string) {
	t.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(secret)
	return base64.RawURLEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(sum[:])
}

func (b *referencePopupBrowser) startBody(commitment string) map[string]any {
	return map[string]any{"flowID": b.flowID, "provider": "reference-oidc", "callback": b.origin + "/social/complete", "errorCallback": b.origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false, "mode": "popup", "popupCommitment": commitment}
}

func (b *referencePopupBrowser) start(key string) referencePopupStart {
	b.t.Helper()
	ack, commitment := newReferencePopupAcknowledgement(b.t)
	s := b.startWith(key, commitment)
	s.ack = ack
	return s
}

func (b *referencePopupBrowser) startWith(key, commitment string) referencePopupStart {
	b.t.Helper()
	out := b.post("/v1/oauth/signin-start", b.origin, b.startBody(commitment), map[string]string{"Idempotency-Key": key})
	var result struct{ RedirectURI, Channel, TransactionID, State, Nonce string }
	err := json.NewDecoder(out.Body).Decode(&result)
	out.Body.Close()
	if out.StatusCode != http.StatusOK || err != nil || result.RedirectURI == "" || len(result.Channel) != 43 || result.TransactionID == "" || result.State != "" || result.Nonce != "" {
		b.t.Fatal("public popup initiation failed", out.StatusCode, err)
	}
	return referencePopupStart{commitment: commitment, redirectURI: result.RedirectURI, channel: result.Channel, transactionID: result.TransactionID}
}

// authorize runs the popup window: the provider authorizes and navigates the
// popup to the callback, whose response is returned unread.
func (b *referencePopupBrowser) authorize(s referencePopupStart) (*http.Response, string) {
	b.t.Helper()
	authorization := b.get(s.redirectURI)
	authorization.Body.Close()
	if authorization.StatusCode != http.StatusSeeOther {
		b.t.Fatal("controlled provider did not navigate the popup back", authorization.StatusCode)
	}
	callbackURL := authorization.Header.Get("Location")
	return b.get(callbackURL), callbackURL
}

// page reads a popup result page and returns its posted data, checking that
// the page carries no credential and only the hashed script may run.
func (b *referencePopupBrowser) page(out *http.Response, code string) map[string]string {
	b.t.Helper()
	body, err := io.ReadAll(out.Body)
	out.Body.Close()
	if err != nil || out.StatusCode != http.StatusOK || len(out.Cookies()) != 0 || out.Header.Get("Location") != "" || !strings.HasPrefix(out.Header.Get("Content-Type"), "text/html") || out.Header.Get("Cache-Control") != "no-store" || out.Header.Get("Referrer-Policy") != "no-referrer" {
		b.t.Fatal("popup callback did not answer with a credential-free page", out.StatusCode, err)
	}
	match := referencePopupPage.FindStringSubmatch(string(body))
	if match == nil {
		b.t.Fatal("popup page shape", string(body))
	}
	sum := sha256.Sum256([]byte(match[2]))
	if out.Header.Get("Content-Security-Policy") != "default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" {
		b.t.Fatal("popup page CSP does not admit exactly its static script", out.Header.Get("Content-Security-Policy"))
	}
	if code != "" && strings.Contains(string(body), code) {
		b.t.Fatal("popup page carries the provider code")
	}
	var data map[string]string
	if err := json.Unmarshal([]byte(match[1]), &data); err != nil || data["targetOrigin"] != b.origin {
		b.t.Fatal("popup page does not target exactly the configured origin", match[1])
	}
	return data
}

func (b *referencePopupBrowser) complete(requestOrigin, channel, result, ack string, headers map[string]string) *http.Response {
	b.t.Helper()
	return b.post("/v1/oauth/popup-complete", requestOrigin, map[string]any{"channel": channel, "result": result, "acknowledgement": ack}, headers)
}

func referencePopupRefused(t *testing.T, out *http.Response, status int, code, why string) {
	t.Helper()
	var body struct{ Error string }
	err := json.NewDecoder(out.Body).Decode(&body)
	out.Body.Close()
	if out.StatusCode != status || len(out.Cookies()) != 0 || code != "" && (err != nil || body.Error != code) {
		t.Fatal(why, out.StatusCode, body.Error)
	}
}

func proveReferenceSocialPopupHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, d reference.ReferenceDependencies, refusals bool) {
	t.Helper()
	if refusals {
		proveReferenceSocialPopupRefusalsHTTP(t, ctx, base, endpoint, origin, provider, user, d)
		return
	}
	b := newReferencePopupBrowser(t, ctx, base, endpoint, origin)
	a := b.start("reference-popup-a")
	if again := b.startWith("reference-popup-a", a.commitment); again.redirectURI != a.redirectURI || again.channel != a.channel || again.transactionID != a.transactionID {
		t.Fatal("keyed popup retry renewed or replaced its transaction")
	}
	_, otherCommitment := newReferencePopupAcknowledgement(t)
	conflict := b.post("/v1/oauth/signin-start", origin, b.startBody(otherCommitment), map[string]string{"Idempotency-Key": "reference-popup-a"})
	referencePopupRefused(t, conflict, http.StatusConflict, "conflict", "one key accepted another popup commitment")

	before := provider.exchanges.Load()
	stored := referenceIdentityTables(t, ctx, d)
	callbackA, callbackURL := b.authorize(a)
	parsed, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	pageA := b.page(callbackA, parsed.Query().Get("code"))
	// The popup callback reserves, exchanges and records nothing: every
	// identity table is byte-identical. Only the shared HTTP rate store in
	// public counts the request.
	if after := referenceIdentityTables(t, ctx, d); !maps.Equal(stored, after) {
		for table, digest := range after {
			if stored[table] != digest {
				t.Error("popup callback wrote", table)
			}
		}
		t.Fatal("popup callback wrote identity state")
	}
	if pageA["channel"] != a.channel || pageA["result"] == "" || pageA["error"] != "" || provider.exchanges.Load() != before || !socialTransactionIntact(t, ctx, d, a.transactionID) {
		t.Fatal("popup callback exchanged, consumed or misrouted its transaction")
	}
	other := b.start("reference-popup-b")
	callbackB, _ := b.authorize(other)
	pageB := b.page(callbackB, "")
	if pageB["channel"] != other.channel || pageB["channel"] == pageA["channel"] {
		t.Fatal("popup channels are not per transaction")
	}

	// None of these refusals consumes the transaction: the acknowledgement,
	// channel and sealed result are checked before any reservation.
	wrong, _ := newReferencePopupAcknowledgement(t)
	referencePopupRefused(t, b.complete(origin, a.channel, pageA["result"], wrong, nil), http.StatusForbidden, "denied", "a wrong acknowledgement completed the popup")
	referencePopupRefused(t, b.complete(origin, a.channel, pageB["result"], a.ack, nil), http.StatusForbidden, "denied", "another transaction's sealed result opened under this channel")
	referencePopupRefused(t, b.complete(origin, other.channel, pageA["result"], a.ack, nil), http.StatusForbidden, "denied", "a sealed result opened under another channel")
	tampered := []byte(pageA["result"])
	if tampered[len(tampered)/2] == 'A' {
		tampered[len(tampered)/2] = 'B'
	} else {
		tampered[len(tampered)/2] = 'A'
	}
	referencePopupRefused(t, b.complete(origin, a.channel, string(tampered), a.ack, nil), http.StatusForbidden, "denied", "a tampered sealed result opened")
	referencePopupRefused(t, b.complete("https://foreign.example", a.channel, pageA["result"], a.ack, nil), http.StatusForbidden, "", "a foreign origin reached popup-complete")
	referencePopupRefused(t, b.complete(origin, a.channel, pageA["result"], a.ack, map[string]string{"Idempotency-Key": "reference-popup"}), http.StatusBadRequest, "invalid_request", "popup-complete accepted an Idempotency-Key")
	if !socialTransactionIntact(t, ctx, d, a.transactionID) || provider.exchanges.Load() != before {
		t.Fatal("a refused popup-complete consumed or exchanged the transaction")
	}

	out := b.complete(origin, a.channel, pageA["result"], a.ack, nil)
	var status struct{ Status string }
	err = json.NewDecoder(out.Body).Decode(&status)
	out.Body.Close()
	if out.StatusCode != http.StatusOK || err != nil || status.Status != "signed_in" || len(out.Cookies()) != 2 || provider.exchanges.Load() != before+1 || out.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("popup-complete did not deliver one committed session", out.StatusCode, err)
	}
	for _, cookie := range out.Cookies() {
		if !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" {
			t.Fatal("popup session cookie attributes", cookie.Name)
		}
	}
	// The digest sees writes: the completion's commit changes it.
	if maps.Equal(stored, referenceIdentityTables(t, ctx, d)) {
		t.Fatal("identity table digest did not observe the committed signin")
	}
	session := b.get(endpoint + "/v1/session/get")
	var current struct {
		Authenticated bool
		UserID        string `json:"userID"`
	}
	err = json.NewDecoder(session.Body).Decode(&current)
	session.Body.Close()
	if session.StatusCode != http.StatusOK || err != nil || !current.Authenticated {
		t.Fatal("popup signin did not authenticate the opener's browser", session.StatusCode, err)
	}
	referencePopupRefused(t, b.complete(origin, a.channel, pageA["result"], a.ack, nil), http.StatusConflict, "replayed", "a completed popup transaction completed again")
	replayedCallback := b.get(callbackURL)
	referencePopupRefused(t, replayedCallback, http.StatusConflict, "replayed", "a completed popup transaction's callback rendered again")
	if socialTransactionIntact(t, ctx, d, a.transactionID) {
		t.Fatal("completed popup transaction kept its exchange secrets")
	}
}

// proveReferenceSocialPopupRefusalsHTTP proves parity with the redirect
// callback for an account the profile refuses, and provider denial.
func proveReferenceSocialPopupRefusalsHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, d reference.ReferenceDependencies) {
	t.Helper()
	b := newReferencePopupBrowser(t, ctx, base, endpoint, origin)
	// An MFA-enrolled user is refused exactly as the redirect callback refuses
	// it: a definite 403 that closes the transaction, with no session.
	mfa := b.start("reference-popup-mfa")
	callback, _ := b.authorize(mfa)
	page := b.page(callback, "")
	setReferenceMFAActive(t, ctx, d, user, true)
	referencePopupRefused(t, b.complete(origin, mfa.channel, page["result"], mfa.ack, nil), http.StatusForbidden, "denied", "popup-complete signed in an MFA-enrolled user")
	setReferenceMFAActive(t, ctx, d, user, false)
	referencePopupRefused(t, b.complete(origin, mfa.channel, page["result"], mfa.ack, nil), http.StatusConflict, "replayed", "a refused popup transaction reopened")

	// Provider denial closes the transaction at the callback and the page
	// carries only the closed code, never the provider's error text.
	denied := b.start("reference-popup-denied")
	provider.denyAuthorization.Store(true)
	callback, _ = b.authorize(denied)
	page = b.page(callback, "access_denied")
	if page["channel"] != denied.channel || page["error"] != "denied" || page["result"] != "" || len(page) != 3 || socialTransactionIntact(t, ctx, d, denied.transactionID) {
		t.Fatal("provider denial was not closed and reported as the closed code", page)
	}
	out := b.get(endpoint + "/v1/session/get")
	var current struct{ Authenticated bool }
	err := json.NewDecoder(out.Body).Decode(&current)
	out.Body.Close()
	if err != nil || current.Authenticated {
		t.Fatal("a refused popup signin authenticated the browser")
	}
}

// referenceIdentityTables digests the contents of every table outside the
// shared HTTP rate store (search_path public) and the system catalogs.
func referenceIdentityTables(t *testing.T, ctx context.Context, d reference.ReferenceDependencies) map[string]string {
	t.Helper()
	rows, err := d.PostgreSQL.Raw().Query(ctx, `SELECT format('%I.%I', table_schema, table_name), md5(query_to_xml(format('SELECT * FROM %I.%I', table_schema, table_name), true, false, '')::text) FROM information_schema.tables WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema','public')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var table, digest string
		if err := rows.Scan(&table, &digest); err != nil {
			t.Fatal(err)
		}
		out[table] = digest
	}
	if rows.Err() != nil || len(out) == 0 {
		t.Fatal("identity tables could not be digested", rows.Err())
	}
	return out
}

// proveNativeSocialSigninPopup wires the native popup owner against real
// transactions: popup and the other modes never complete each other, the
// transport's parsed callback must agree with the sealed Raw query, and only
// the matching acknowledgement completes the popup, once.
func proveNativeSocialSigninPopup(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, service *oauthpg.SigninCompletionService, r oauth.SigninStartRequest, start oauth.SigninStartResult, f *nativeSigninCompletionFixture) {
	t.Helper()
	profile := c.SocialOAuth.Providers[0].Profile()
	startWith := func(key string, tokenMode bool, popup oauth.PopupCommitment) oauth.SigninStartResult {
		t.Helper()
		request := r
		request.TokenMode, request.Popup = tokenMode, popup
		var err error
		if request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(key)); err != nil {
			t.Fatal(err)
		}
		out, err := owner.SigninStart(ctx, request)
		if err != nil || out.TransactionID == "" || out.TransactionID == start.TransactionID || out.Channel.Valid() != (popup != oauth.PopupCommitment{}) {
			t.Fatal("separate signin start failed", key, err)
		}
		return out
	}
	authorize := func(redirect url.URL) string {
		t.Helper()
		client := *f.provider.server.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, redirect.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil || response.StatusCode != http.StatusSeeOther {
			t.Fatal("provider authorization did not return a code", response.StatusCode, err)
		}
		return location.RawQuery
	}
	signin := func(raw string) oauth.SigninCallbackRequest {
		t.Helper()
		parsed, err := oauth.ParseQueryCallback(ctx, raw, profile)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(parsed.Destroy)
		return oauth.SigninCallbackRequest{Callback: parsed, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device}
	}
	forbidden := func(why string, err error, transaction string) {
		t.Helper()
		var refused identity.ForbiddenError
		if !errors.As(err, &refused) || !socialTransactionIntact(t, ctx, d, transaction) {
			t.Fatal(why, err)
		}
	}
	before := f.provider.exchanges.Load()

	// The popup owner refuses redirect and token transactions.
	rawRedirect := authorize(start.RedirectURI)
	_, err := service.PopupCallback(ctx, oauth.PopupCallbackRequest{Signin: signin(rawRedirect), Raw: rawRedirect})
	forbidden("popup callback accepted a redirect transaction", err, start.TransactionID)
	token := startWith("native-popup-token", true, oauth.PopupCommitment{})
	rawToken := (url.Values{"code": {"not-exchanged"}, "state": {token.State}, "iss": {profile.Issuer}}).Encode()
	_, err = service.PopupCallback(ctx, oauth.PopupCallbackRequest{Signin: signin(rawToken), Raw: rawToken})
	forbidden("popup callback accepted a token transaction", err, token.TransactionID)

	secret, commitment := newReferencePopupAcknowledgement(t)
	ack, err := oauth.ParsePopupAcknowledgement(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.RawURLEncoding.EncodeToString(func() []byte { c := ack.Commitment(); return c[:] }()); got != commitment {
		t.Fatal("acknowledgement commitment mismatch")
	}
	popup := startWith("native-popup", false, ack.Commitment())
	rawPopup := authorize(popup.RedirectURI)

	// The transport's parsed callback must carry the sealed Raw query's state.
	_, err = service.PopupCallback(ctx, oauth.PopupCallbackRequest{Signin: signin(rawRedirect), Raw: rawPopup})
	forbidden("popup callback sealed a Raw state the parsed callback did not carry", err, popup.TransactionID)
	_, err = service.PopupCallback(ctx, oauth.PopupCallbackRequest{Signin: signin(rawPopup), Raw: rawRedirect})
	forbidden("popup callback sealed another transaction's Raw query", err, start.TransactionID)

	// The redirect callback and signin-token refuse the popup transaction.
	_, err = service.Callback(ctx, signin(rawPopup))
	forbidden("redirect callback completed a popup transaction", err, popup.TransactionID)
	idempotency, err := identity.NewIdempotencyKey([]byte("native-popup-signin-token"))
	if err != nil {
		t.Fatal(err)
	}
	platform := f.provider.platformIDToken(t, "stable-provider-subject", popup.RedirectURI.Query().Get("nonce"))
	_, err = service.SigninToken(ctx, oauth.SigninTokenRequest{TenantID: r.TenantID, Provider: r.Provider, State: popup.RedirectURI.Query().Get("state"), Credential: oauth.TokenCredential{IDToken: platform, Audience: referencePlatformAudience}, IdempotencyKey: idempotency, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
	forbidden("signin-token completed a popup transaction", err, popup.TransactionID)

	page, err := service.PopupCallback(ctx, oauth.PopupCallbackRequest{Signin: signin(rawPopup), Raw: rawPopup})
	if err != nil || page.Channel != popup.Channel || !page.Result.Valid() || page.Denied || page.TargetOrigin != r.Origin || !socialTransactionIntact(t, ctx, d, popup.TransactionID) {
		t.Fatal("native popup callback did not seal its own result", err)
	}
	complete := func(a oauth.PopupAcknowledgement) (oauth.SigninCallbackResult, error) {
		return service.PopupComplete(ctx, oauth.PopupCompleteRequest{TenantID: r.TenantID, Provider: r.Provider, Channel: page.Channel, Result: page.Result, Acknowledgement: a, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
	}
	wrongSecret, _ := newReferencePopupAcknowledgement(t)
	wrong, err := oauth.ParsePopupAcknowledgement(wrongSecret)
	if err != nil {
		t.Fatal(err)
	}
	_, err = complete(wrong)
	forbidden("a wrong acknowledgement completed the popup", err, popup.TransactionID)
	if f.provider.exchanges.Load() != before {
		t.Fatal("a refused popup step exchanged a code")
	}
	out, err := complete(ack)
	if err != nil || out.Session.Token == (session.Token{}) || out.CSRFToken == (session.CSRFToken{}) || out.Session.Replayed || f.provider.exchanges.Load() != before+1 {
		t.Fatal("native popup-complete did not issue one session", err)
	}
	var replayed oauth.PopupReplayedError
	if again, err := complete(ack); !errors.As(err, &replayed) || again.Session.Token != (session.Token{}) {
		t.Fatal("completed popup transaction completed again", err)
	}
}
