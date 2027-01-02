package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	oauth "github.com/faustbrian/go-identity/oauth"
)

const formPostCode = "form-post-code"

func formPostProfile() oauth.ProviderProfile {
	p := queryProfile()
	p.ResponseMode = "form_post"
	return p
}

func formPostBody(values url.Values) string {
	values.Set("state", testNonce)
	values.Set("iss", "https://issuer.example")
	return values.Encode()
}

func formPostProvider(t *testing.T, key *ecdsa.PrivateKey) *oauth.OIDCProvider {
	t.Helper()
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.ResponseMode = "form_post"
	p, err := oauth.NewOIDCProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func codeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func formPostClaims() map[string]any {
	claims := oidcClaims()
	claims["c_hash"] = codeHash(formPostCode)
	return claims
}

func parseFormPost(t *testing.T, profile oauth.ProviderProfile, body string) oauth.Callback {
	t.Helper()
	callback, err := oauth.ParseFormPostCallback(context.Background(), body, profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(callback.Destroy)
	return callback
}

func TestParseFormPostCallbackAcceptsExactlyOneVariant(t *testing.T) {
	profile := formPostProfile()
	success := parseFormPost(t, profile, formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}, "user": {`{"name":{"firstName":"A"}}`}}))
	if _, ok := success.Input(); !ok || success.Denied() || success.Token() || !success.FormPost() {
		t.Fatal("form-post success misidentified")
	}
	var lent string
	if err := success.UseFormPostIDToken(context.Background(), func(_ context.Context, token []byte) error {
		lent = string(token)
		return nil
	}); err != nil || lent != "a.b.c" {
		t.Fatal("form-post success did not lend its ID token", err)
	}
	denied := parseFormPost(t, profile, formPostBody(url.Values{"error": {"user_cancelled_authorize"}, "error_description": {"cancelled"}}))
	if !denied.Denied() || !denied.FormPost() {
		t.Fatal("form-post denial misidentified")
	}
	if denied.UseFormPostIDToken(context.Background(), func(context.Context, []byte) error { return nil }) == nil {
		t.Fatal("denial lent an ID token")
	}
	success.Destroy()
	if success.UseFormPostIDToken(context.Background(), func(context.Context, []byte) error { return nil }) == nil {
		t.Fatal("destroyed callback lent its ID token")
	}
}

func TestParseFormPostCallbackRefusesOpenShapes(t *testing.T) {
	profile := formPostProfile()
	for name, body := range map[string]string{
		"code without id_token": formPostBody(url.Values{"code": {formPostCode}}),
		"error with id_token":   formPostBody(url.Values{"error": {"access_denied"}, "id_token": {"a.b.c"}}),
		"code and error":        formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}, "error": {"access_denied"}}),
		"neither":               formPostBody(url.Values{"id_token": {"a.b.c"}}),
		"malformed id_token":    formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b"}}),
		"id_token with padding": formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c="}}),
		"access token":          formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}, "access_token": {"x"}}),
		"success description":   formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}, "error_description": {"x"}}),
		"missing iss":           url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}, "state": {testNonce}}.Encode(),
		"another iss":           strings.Replace(formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}), "issuer.example", "other.example", 1),
		"duplicate code":        formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}) + "&code=again",
		"noncanonical state":    strings.Replace(formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}), testNonce, testNonce[:42], 1),
		"oversized id_token":    formPostBody(url.Values{"code": {formPostCode}, "id_token": {strings.Repeat("a", 16384) + ".b.c"}}),
	} {
		if _, err := oauth.ParseFormPostCallback(context.Background(), body, profile); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := oauth.ParseFormPostCallback(context.Background(), formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}), queryProfile()); err == nil {
		t.Fatal("form-post body accepted under a query profile")
	}
	if _, err := oauth.ParseQueryCallback(context.Background(), formPostBody(url.Values{"code": {formPostCode}}), profile); err == nil {
		t.Fatal("query parse accepted a form-post profile")
	}
	if _, err := oauth.ParseQueryCallback(context.Background(), formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}), queryProfile()); err == nil {
		t.Fatal("query callback accepted an id_token")
	}
}

func TestFormPostProviderProfileAndAuthorization(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := formPostProvider(t, key)
	profile := p.Profile()
	if profile.ResponseMode != "form_post" || profile.ValidateFormPostCallback() != nil || profile.ValidateQueryCallback() == nil {
		t.Fatal("form-post provider profile", profile.ResponseMode)
	}
	request, err := p.Authorization(context.Background(), oauth.AuthorizationParameters{State: testNonce, Nonce: testNonce, PKCEChallenge: testNonce})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(request.URL())
	if err != nil || parsed.Query().Get("response_mode") != "form_post" {
		t.Fatal("authorization did not request form_post")
	}
	query := tokenCredentialProvider(t, key)
	if query.Profile().ResponseMode != "query" {
		t.Fatal("default response mode changed")
	}
	for _, mode := range []string{"fragment", "query.jwt", "FORM_POST"} {
		c := providerConfig(t, "https://issuer.example/token", nil, key)
		c.ResponseMode = mode
		if _, err := oauth.NewOIDCProvider(c); err == nil {
			t.Fatalf("response mode %q accepted", mode)
		}
	}
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.Issuer, c.ResponseMode = "https://accounts.google.com", "form_post"
	if _, err := oauth.NewGoogleAccountsProvider(c); err == nil {
		t.Fatal("Google Accounts accepted form_post")
	}
}

func TestVerifyFormPostIDTokenBindsCodeNonceAndAudience(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := formPostProvider(t, key)
	profile := p.Profile()
	issuedAfter := testNow.Add(-30 * time.Second)
	verify := func(claims map[string]any, code string, signer *ecdsa.PrivateKey) error {
		t.Helper()
		token := esToken(t, signer, claims)
		callback := parseFormPost(t, profile, formPostBody(url.Values{"code": {code}, "id_token": {token}}))
		_, err := p.VerifyFormPostIDToken(context.Background(), callback, testNonce, issuedAfter)
		return err
	}
	callback := parseFormPost(t, profile, formPostBody(url.Values{"code": {formPostCode}, "id_token": {esToken(t, key, formPostClaims())}}))
	got, err := p.VerifyFormPostIDToken(context.Background(), callback, testNonce, issuedAfter)
	if err != nil || got.Subject() != "provider-subject" || got.Issuer() != "https://issuer.example" {
		t.Fatal("bound front-channel token refused", err)
	}
	with := func(change func(map[string]any)) map[string]any {
		claims := formPostClaims()
		change(claims)
		return claims
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		claims map[string]any
		code   string
		signer *ecdsa.PrivateKey
	}{
		"missing c_hash":      {with(func(c map[string]any) { delete(c, "c_hash") }), formPostCode, key},
		"another code":        {formPostClaims(), "another-code", key},
		"wrong c_hash":        {with(func(c map[string]any) { c["c_hash"] = codeHash("x") }), formPostCode, key},
		"another nonce":       {with(func(c map[string]any) { c["nonce"] = strings.Repeat("B", 43) }), formPostCode, key},
		"another audience":    {with(func(c map[string]any) { c["aud"] = "other-client" }), formPostCode, key},
		"two audiences":       {with(func(c map[string]any) { c["aud"] = []string{"client:+ secret", "other"}; c["azp"] = "client:+ secret" }), formPostCode, key},
		"another azp":         {with(func(c map[string]any) { c["azp"] = "other-client" }), formPostCode, key},
		"another issuer":      {with(func(c map[string]any) { c["iss"] = "https://other.example" }), formPostCode, key},
		"expired":             {with(func(c map[string]any) { c["exp"] = testNow.Add(-2 * time.Minute).Unix() }), formPostCode, key},
		"issued before start": {with(func(c map[string]any) { c["iat"] = testNow.Add(-2 * time.Minute).Unix() }), formPostCode, key},
		"no subject":          {with(func(c map[string]any) { delete(c, "sub") }), formPostCode, key},
		"another signer":      {formPostClaims(), formPostCode, other},
	} {
		if err := verify(test.claims, test.code, test.signer); err == nil {
			t.Fatalf("%s accepted", name)
		} else {
			requireTokenKind(t, err, oauth.InvalidProof, name)
		}
	}
	if err := verify(with(func(c map[string]any) { c["azp"] = "client:+ secret" }), formPostCode, key); err != nil {
		t.Fatal("matching azp refused", err)
	}
}

func TestVerifyFormPostIDTokenRefusesWrongModesAndOutages(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := formPostProvider(t, key)
	token := esToken(t, key, formPostClaims())
	callback := parseFormPost(t, p.Profile(), formPostBody(url.Values{"code": {formPostCode}, "id_token": {token}}))
	query := tokenCredentialProvider(t, key)
	if _, err := query.VerifyFormPostIDToken(context.Background(), callback, testNonce, testNow); err == nil {
		t.Fatal("query provider verified a form-post token")
	}
	queryCallback, err := oauth.ParseQueryCallback(context.Background(), formPostBody(url.Values{"code": {formPostCode}}), queryProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer queryCallback.Destroy()
	if _, err := p.VerifyFormPostIDToken(context.Background(), queryCallback, testNonce, testNow); err == nil {
		t.Fatal("query callback verified as form post")
	}
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.ResponseMode = "form_post"
	c.KeySet = erroringKeySet{err: oauth.ErrKeySetUnavailable}
	outage, err := oauth.NewOIDCProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	defer outage.Close()
	_, err = outage.VerifyFormPostIDToken(context.Background(), callback, testNonce, testNow.Add(-time.Second))
	requireTokenKind(t, err, oauth.Unavailable, "key-set outage")
	p.Close()
	_, err = p.VerifyFormPostIDToken(context.Background(), callback, testNonce, testNow.Add(-time.Second))
	requireTokenKind(t, err, oauth.Unavailable, "closed provider")
}

func TestFormPostCallbackRequestShape(t *testing.T) {
	start := signinStartRequest(t)
	callback := parseFormPost(t, formPostProfile(), formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}))
	r := oauth.FormPostCallbackRequest{Callback: callback, TenantID: start.TenantID, Correlation: start.FlowCookie, Origin: start.Origin, Network: start.Network}
	if err := r.Validate(); err != nil {
		t.Fatal("complete form_post request refused", err)
	}
	query, err := oauth.ParseQueryCallback(context.Background(), formPostBody(url.Values{"code": {formPostCode}}), queryProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer query.Destroy()
	for name, change := range map[string]func(*oauth.FormPostCallbackRequest){
		"query callback":   func(r *oauth.FormPostCallbackRequest) { r.Callback = query },
		"no callback":      func(r *oauth.FormPostCallbackRequest) { r.Callback = oauth.Callback{} },
		"origin with path": func(r *oauth.FormPostCallbackRequest) { r.Origin += "/" },
		"network port":     func(r *oauth.FormPostCallbackRequest) { r.Network += ":443" },
		"no correlation":   func(r *oauth.FormPostCallbackRequest) { r.Correlation = auth.BearerCredential{} },
		"padded": func(r *oauth.FormPostCallbackRequest) {
			r.Correlation = auth.NewBearerCredential(r.Correlation.Token() + "=")
		},
		"short": func(r *oauth.FormPostCallbackRequest) {
			r.Correlation = auth.NewBearerCredential(r.Correlation.Token()[:42])
		},
		"48 bytes": func(r *oauth.FormPostCallbackRequest) {
			r.Correlation = auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 48)))
		},
		"noncanonical": func(r *oauth.FormPostCallbackRequest) {
			r.Correlation = auth.NewBearerCredential(r.Correlation.Token()[:42] + "B")
		},
	} {
		bad := r
		change(&bad)
		if bad.Validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if text := fmt.Sprintf("%v", r); !strings.Contains(text, "redacted") {
		t.Fatal("request formatting not redacted")
	}
}

func unadvertisedProvider(t *testing.T, key *ecdsa.PrivateKey) *oauth.OIDCProvider {
	t.Helper()
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.ResponseMode, c.ResponseIssuerUnadvertised = "form_post", true
	p, err := oauth.NewOIDCProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestFormPostMissingIssuerFollowsTheAdvertisedFlag(t *testing.T) {
	withoutIss := func(values url.Values) string {
		values.Set("state", testNonce)
		return values.Encode()
	}
	success := withoutIss(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}})
	denial := withoutIss(url.Values{"error": {"access_denied"}})
	advertised := formPostProfile()
	unadvertised := formPostProfile()
	unadvertised.ResponseIssuerUnadvertised = true
	for _, body := range []string{success, denial} {
		if _, err := oauth.ParseFormPostCallback(context.Background(), body, advertised); err == nil {
			t.Fatal("advertised provider accepted a missing iss")
		}
		callback, err := oauth.ParseFormPostCallback(context.Background(), body, unadvertised)
		if err != nil {
			t.Fatal("unadvertised provider refused a missing iss", err)
		}
		callback.Destroy()
	}
	wrong := strings.Replace(formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}), "issuer.example", "other.example", 1)
	if _, err := oauth.ParseFormPostCallback(context.Background(), wrong, unadvertised); err == nil {
		t.Fatal("unadvertised provider accepted a present wrong iss")
	}
	query := queryProfile()
	query.ResponseIssuerUnadvertised = true
	if query.ValidateQueryCallback() == nil {
		t.Fatal("a query profile accepted the unadvertised flag")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.ResponseIssuerUnadvertised = true
	if _, err := oauth.NewOIDCProvider(c); err == nil {
		t.Fatal("query provider accepted the unadvertised flag")
	}
	p := unadvertisedProvider(t, key)
	if !p.Profile().ResponseIssuerUnadvertised {
		t.Fatal("profile lost the unadvertised flag")
	}
	// Without the iss parameter the token's signed iss is the issuer proof.
	verify := func(claims map[string]any) error {
		t.Helper()
		callback := parseFormPost(t, p.Profile(), withoutIss(url.Values{"code": {formPostCode}, "id_token": {esToken(t, key, claims)}}))
		_, err := p.VerifyFormPostIDToken(context.Background(), callback, testNonce, testNow.Add(-30*time.Second))
		return err
	}
	if err := verify(formPostClaims()); err != nil {
		t.Fatal("unadvertised success with a proved token iss refused", err)
	}
	claims := formPostClaims()
	claims["iss"] = "https://other.example"
	requireTokenKind(t, verify(claims), oauth.InvalidProof, "token from another issuer without the iss parameter")
}

func TestVerifyFormPostIDTokenRefusesFoldInShapes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := formPostProvider(t, key)
	issuedAfter := testNow.Add(-30 * time.Second)
	verify := func(token string, profile oauth.ProviderProfile) error {
		t.Helper()
		callback := parseFormPost(t, profile, formPostBody(url.Values{"code": {formPostCode}, "id_token": {token}}))
		_, err := p.VerifyFormPostIDToken(context.Background(), callback, testNonce, issuedAfter)
		return err
	}
	noNonce := formPostClaims()
	delete(noNonce, "nonce")
	requireTokenKind(t, verify(esToken(t, key, noNonce), p.Profile()), oauth.InvalidProof, "missing nonce claim")
	future := formPostClaims()
	future["iat"] = testNow.Add(10 * time.Minute).Unix()
	future["exp"] = testNow.Add(20 * time.Minute).Unix()
	requireTokenKind(t, verify(esToken(t, key, future), p.Profile()), oauth.InvalidProof, "future iat")
	hs := rawToken(t, `{"alg":"HS256","typ":"JWT"}`, formPostClaims(), hs256Signer([]byte("secret")))
	requireTokenKind(t, verify(hs, p.Profile()), oauth.InvalidProof, "HS256 header")
	other := p.Profile()
	other.ClientID = "another-client"
	requireTokenKind(t, verify(esToken(t, key, formPostClaims()), other), oauth.InvalidInput, "callback parsed under another profile")
}

func TestFormPostCallbackTravelsOnlyInItsOwnRequest(t *testing.T) {
	start := signinStartRequest(t)
	callback := parseFormPost(t, formPostProfile(), formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}))
	signin := oauth.SigninCallbackRequest{Callback: callback, TenantID: start.TenantID, FlowCookie: start.FlowCookie, Origin: start.Origin, Network: start.Network, Device: start.Device}
	if signin.Validate() == nil {
		t.Fatal("SigninCallbackRequest carried a form_post callback")
	}
	link := oauth.CallbackRequest{Callback: callback, TenantID: start.TenantID, Session: start.FlowCookie, Origin: start.Origin, Network: start.Network}
	if link.Validate() == nil {
		t.Fatal("CallbackRequest carried a form_post callback")
	}
	if (oauth.FormPostCallbackRequest{Callback: callback, TenantID: start.TenantID, Correlation: start.FlowCookie, Origin: start.Origin, Network: start.Network}).Validate() != nil {
		t.Fatal("FormPostCallbackRequest refused its callback")
	}
}

func TestOAuth2ProfilesRefuseTheUnadvertisedIssuerFlag(t *testing.T) {
	shared := sharedOAuth2QueryProfile()
	body := "code=c&state=" + testNonce + "&iss=" + url.QueryEscape(shared.Issuer)
	control, err := oauth.ParseSharedOAuth2QueryCallback(context.Background(), body, shared.RedirectURI, shared)
	if err != nil {
		t.Fatal("control: shared OAuth2 callback refused", err)
	}
	control.Destroy()
	distinct := shared
	distinct.ClientAuthentication = oauth.ClientSecretPost
	controlDistinct := distinct.ValidateOAuth2Callback() == nil
	shared.ResponseIssuerUnadvertised = true
	if _, err := oauth.ParseSharedOAuth2QueryCallback(context.Background(), body, shared.RedirectURI, shared); err == nil {
		t.Fatal("a shared OAuth2 profile accepted the unadvertised issuer flag")
	}
	distinct.ResponseIssuerUnadvertised = true
	if controlDistinct && distinct.ValidateOAuth2Callback() == nil {
		t.Fatal("a distinct-route OAuth2 profile accepted the unadvertised issuer flag")
	}
	if !controlDistinct {
		t.Fatal("control: distinct-route OAuth2 profile invalid")
	}
}

// The second step of a form_post link admits only a reparsed form_post
// callback with the signed-in session, and a bounded sealed result.
func TestFormPostLinkRequestShapes(t *testing.T) {
	start := signinStartRequest(t)
	callback := parseFormPost(t, formPostProfile(), formPostBody(url.Values{"code": {formPostCode}, "id_token": {"a.b.c"}}))
	link := oauth.CallbackRequest{Callback: callback, TenantID: start.TenantID, Session: start.FlowCookie, Origin: start.Origin, Network: start.Network}
	if err := link.ValidateFormPostLink(); err != nil {
		t.Fatal("reparsed form_post link callback refused", err)
	}
	if link.Validate() == nil {
		t.Fatal("an ordinary callback request admitted a form_post callback")
	}
	query, err := oauth.ParseQueryCallback(context.Background(), formPostBody(url.Values{"code": {formPostCode}}), queryProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer query.Destroy()
	for name, change := range map[string]func(*oauth.CallbackRequest){
		"query callback": func(r *oauth.CallbackRequest) { r.Callback = query },
		"no session":     func(r *oauth.CallbackRequest) { r.Session = auth.BearerCredential{} },
		"network port":   func(r *oauth.CallbackRequest) { r.Network += ":443" },
	} {
		bad := link
		change(&bad)
		if bad.ValidateFormPostLink() == nil {
			t.Fatalf("form_post link %s accepted", name)
		}
	}
	complete := oauth.FormPostLinkCompleteRequest{Result: "sealed", TenantID: start.TenantID, Provider: "apple", Session: start.FlowCookie, Origin: start.Origin, Network: start.Network}
	if err := complete.Validate(); err != nil {
		t.Fatal("complete form_post link request refused", err)
	}
	if text := fmt.Sprintf("%v", complete); !strings.Contains(text, "redacted") || strings.Contains(text, "sealed") {
		t.Fatal("form_post link completion formatting not redacted")
	}
	if _, err := json.Marshal(complete); err == nil {
		t.Fatal("form_post link completion marshalled to JSON")
	}
	if _, err := complete.MarshalText(); err == nil {
		t.Fatal("form_post link completion marshalled to text")
	}
	atBound := complete
	atBound.Result = oauth.EncryptedIdentityResult(strings.Repeat("A", oauth.MaxFormPostLinkResultBytes))
	if err := atBound.Validate(); err != nil {
		t.Fatal("a result at the cookie bound was refused", err)
	}
	for name, change := range map[string]func(*oauth.FormPostLinkCompleteRequest){
		"no result": func(r *oauth.FormPostLinkCompleteRequest) { r.Result = "" },
		"result over the cookie bound": func(r *oauth.FormPostLinkCompleteRequest) {
			r.Result = oauth.EncryptedIdentityResult(strings.Repeat("A", oauth.MaxFormPostLinkResultBytes+1))
		},
		"no provider": func(r *oauth.FormPostLinkCompleteRequest) { r.Provider = "" },
		"no session":  func(r *oauth.FormPostLinkCompleteRequest) { r.Session = auth.BearerCredential{} },
		"origin path": func(r *oauth.FormPostLinkCompleteRequest) { r.Origin += "/" },
	} {
		bad := complete
		change(&bad)
		if bad.Validate() == nil {
			t.Fatalf("form_post link completion %s accepted", name)
		}
	}
}
