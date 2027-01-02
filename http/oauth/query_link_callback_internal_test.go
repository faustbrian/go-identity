package oauthhttp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

type queryLinkTestOwner struct {
	sources, callbacks int
	source             oauth.CallbackRateContext
	sourceErr          error
	result             oauth.CallbackResult
	err                error
}

func (o *queryLinkTestOwner) CallbackRateSource(context.Context, oauth.CallbackRequest) (oauth.CallbackRateContext, error) {
	o.sources++
	return o.source, o.sourceErr
}

func (o *queryLinkTestOwner) Callback(context.Context, oauth.CallbackRequest) (oauth.CallbackResult, error) {
	o.callbacks++
	return o.result, o.err
}

func queryLinkedResult(t *testing.T) oauth.CallbackResult {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	receipt := identity.CommandResult{Binding: identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: "identity.account.link-token", RecordID: "account", LinkMode: identity.AccountLinkExplicit, PolicyID: "link-policy", PolicyVersion: 1, SchemaID: "identity-account", SchemaVersion: 1, CorrelationID: string(id)},
		Outcome: identity.CommitOutcomeCommitted, User: identity.User{TenantID: "tenant-a", ID: "user-a", Status: identity.StatusActive, Version: 2}, ExpectedVersion: 1, AuditEventID: "audit-link",
		Link: &identity.AccountLinkReceipt{AccountID: "account", Mode: identity.AccountLinkExplicit, ExpectedAccountVersion: 0, ExpectedSocialLinkVersion: 1, ExpectedCredentialVersion: 1, AccountVersion: 1, SocialLinkVersion: 2, CredentialVersion: 2, AddsCredential: true}}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	callback, err := oauth.NewValidatedCallbackURL("https://app.example/complete", []string{"https://app.example/complete"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := oauth.NewLinkedCallbackResult(receipt, oauth.IdentityResult{ProviderID: "configured", ProviderSubject: "verified-subject", UserID: "user-a", AccountID: "account", RememberPolicy: remember, Outcome: "link"}, callback)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func queryLinkFixture(t *testing.T) (Config, *queryLinkTestOwner, *providerAccessTokenTestFixture) {
	t.Helper()
	c, _, f := linkStartFixture(t, "query")
	owner := &queryLinkTestOwner{source: oauth.CallbackRateContext{ProviderID: "configured", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 5 * time.Minute}, result: queryLinkedResult(t)}
	c.Callback = owner
	return c, owner, f
}

func queryLinkRequest(mutate func(*http.Request)) *http.Request {
	query := url.Values{"code": {"provider-code"}, "state": {base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, "iss": {"https://issuer.example"}}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://app.example/v1/oauth/callback?"+query.Encode(), nil)
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if mutate != nil {
		mutate(r)
	}
	return r
}

func serveQueryLink(t *testing.T, c Config, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := NewCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A committed link redirects to its original callback with no-store and no
// referrer.
func TestQueryLinkCallbackRedirectsTheCommittedLink(t *testing.T) {
	c, owner, _ := queryLinkFixture(t)
	w := serveQueryLink(t, c, queryLinkRequest(nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://app.example/complete" || w.Header().Get("Referrer-Policy") != "no-referrer" || owner.sources != 1 || owner.callbacks != 1 {
		t.Fatal("the committed link was not redirected", w.Code, w.Header())
	}
}

// The attribution must name this provider and pass transaction admission;
// the callback's refusals map to their status, and a result without a
// redirect is unavailable.
func TestQueryLinkCallbackAdmissionAndOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(*queryLinkTestOwner)
		status    int
		callbacks int
	}{
		{"other provider", func(o *queryLinkTestOwner) { o.source.ProviderID = "other" }, 403, 0},
		{"source refused", func(o *queryLinkTestOwner) { o.sourceErr = identity.ForbiddenError{} }, 403, 0},
		{"refused proof", func(o *queryLinkTestOwner) { o.err = oauthKindError(t, oauth.InvalidProof) }, 403, 1},
		{"invalid input", func(o *queryLinkTestOwner) { o.err = oauthKindError(t, oauth.InvalidInput) }, 400, 1},
		{"unclassified", func(o *queryLinkTestOwner) { o.err = &oauth.Error{} }, 503, 1},
		{"conflict", func(o *queryLinkTestOwner) { o.err = identity.ConflictError{} }, 409, 1},
		{"no redirect", func(o *queryLinkTestOwner) { o.result = oauth.CallbackResult{} }, 503, 1},
		{"outage", func(o *queryLinkTestOwner) { o.err = errors.New("outage") }, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _ := queryLinkFixture(t)
			tc.edit(owner)
			w := serveQueryLink(t, c, queryLinkRequest(nil))
			if w.Code != tc.status || owner.callbacks != tc.callbacks || w.Header().Get("Location") != "" {
				t.Fatal("the outcome was not mapped", w.Code, w.Body.String())
			}
		})
	}
}

// The per-transaction budget is enforced before the callback.
func TestQueryLinkCallbackTransactionBudget(t *testing.T) {
	c, owner, _ := queryLinkFixture(t)
	w := serveQueryLink(t, c, queryLinkRequest(nil))
	for i := 0; w.Code == http.StatusSeeOther && i < 100; i++ {
		w = serveQueryLink(t, c, queryLinkRequest(nil))
	}
	if w.Code != http.StatusTooManyRequests || owner.callbacks == 0 {
		t.Fatal("the transaction budget was not enforced", w.Code)
	}
	calls := owner.callbacks
	if w := serveQueryLink(t, c, queryLinkRequest(nil)); w.Code != http.StatusTooManyRequests || owner.callbacks != calls {
		t.Fatal("a callback over budget reached the owner", w.Code)
	}
}

// A callback with a foreign Origin, or without its session cookie, is
// refused before attribution.
func TestQueryLinkCallbackRefusesBeforeAttribution(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"foreign origin": func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"no cookie":      func(r *http.Request) { r.Header.Del("Cookie") },
		"idempotency":    func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") },
	} {
		c, owner, _ := queryLinkFixture(t)
		w := serveQueryLink(t, c, queryLinkRequest(mutate))
		want := map[string]int{"foreign origin": 403, "no cookie": 400, "idempotency": 400}[name]
		code := map[int]string{400: "invalid_request", 403: "denied"}[want]
		var body struct{ Error string }
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != code || owner.sources != 0 {
			t.Fatal(name, "was not the pinned refusal before attribution", w.Code, w.Body.String())
		}
	}
}

// oauthKindError obtains a real classified oauth error of one kind from a
// public oauth entry point, since the error type has no constructor.
func oauthKindError(t *testing.T, kind oauth.ErrorKind) error {
	t.Helper()
	var err error
	switch kind {
	case oauth.InvalidInput:
		_, err = oauth.NewValidatedCallbackURL("not a url", nil)
	case oauth.InvalidProof:
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		p, pErr := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "configured", Version: 1, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/v1/oauth/callback", ClientID: "client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Timeout: time.Second})
		if pErr != nil {
			t.Fatal(pErr)
		}
		defer p.Close()
		_, err = p.VerifySignedAssertion(t.Context(), oauth.SignedAssertion{IDToken: []byte("e30.e30.AAAA")}, oauth.SignedAssertionNonce{OriginalNonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	case oauth.Refused, oauth.Unavailable, oauth.Unknown, oauth.RefreshGrantRejected:
		t.Fatal("no offline source for kind", kind)
	}
	var classified *oauth.Error
	if !errors.As(err, &classified) || classified.Kind() != kind {
		t.Fatal("could not obtain an oauth error of kind", kind, err)
	}
	return err
}
