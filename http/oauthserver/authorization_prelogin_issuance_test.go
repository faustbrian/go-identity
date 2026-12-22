package oauthserverhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Persistence is the deliberate unit boundary. Original entropy, cookie
// framing, commit-gated issuer, signing, context and HTTP owners remain real.
type preloginHTTPIssuanceExecutor struct {
	session.PreAuthIssuanceExecutor
}

func (preloginHTTPIssuanceExecutor) ExecutePreAuthIssuance(_ context.Context, c session.PreAuthIssueCommand) (session.PreAuthIssueExecution, error) {
	bound, _ := c.Record.OAuthAuthorizationBindings()
	intent, op := bound.Transaction.Binding.Intent, session.PreAuthIssueOperation()
	binding := identity.CommandBinding{CommandID: c.CommandID, TenantID: intent.TenantID, AnonymousFlowID: string(bound.Transaction.Binding.ID),
		ActorID: "oauth-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: string(bound.Transaction.Binding.ID),
		PolicyID: intent.PolicyID, PolicyVersion: intent.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: c.CorrelationID}
	return session.PreAuthIssueExecution{Receipt: identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "prelogin-audit", Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1}}}, nil
}

type preloginHTTPNativeStore struct {
	*humanAuthorizationStore
	client oauth.Client
	clock  oauth.Clock
	key    session.DigestKey
}

func (*preloginHTTPNativeStore) AuthorizationPreloginConfigured() bool { return true }
func (s *preloginHTTPNativeStore) CurrentClient(_ context.Context, id string) (oauth.Client, error) {
	if id != s.client.ID {
		return oauth.Client{}, oauth.ErrInvalidClient
	}
	return oauth.ValidateClient(s.client)
}
func (*preloginHTTPNativeStore) AuthenticateCurrentClient(context.Context, oauth.Client, oauth.ClientAuthentication) error {
	return oauth.ErrInvalidClient
}
func (s *preloginHTTPNativeStore) BeginAuthorizationPrelogin(ctx context.Context, c oauth.AuthorizationPreloginCommand) (session.PreAuthIssueResult, error) {
	issuer, err := session.NewOAuthAuthorizationPreAuthIssuer(preloginHTTPIssuanceExecutor{}, session.PreAuthIssuerConfig{
		ActorID: "oauth-service", Action: session.OAuthAuthorizationPreAuthAction, Origin: c.Scope.Issuer, CallbackURL: c.Scope.RedirectURI,
		PolicyID: "prelogin-policy", PolicyVersion: 1, Clock: s.clock, MaximumDuration: time.Second, FlowTTL: 5 * time.Minute,
		LookupKey: s.key, TokenSize: 32, Purpose: session.PreAuthOAuthAuthorization,
	}, c.Scope)
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	prepared, err := issuer.PrepareOAuthAuthorization(session.PreAuthPrepareInput{CommandID: id, TenantID: c.TenantID, CorrelationID: string(id)})
	if err != nil {
		return session.PreAuthIssueResult{}, err
	}
	return issuer.Issue(ctx, prepared)
}
func (*preloginHTTPNativeStore) CheckAuthorizationPrelogin(context.Context, oauth.AuthorizationPreloginCheckCommand) (oauth.Client, error) {
	return oauth.Client{}, oauth.ErrAccessDenied
}
func (*preloginHTTPNativeStore) AuthorizeFromPrelogin(context.Context, oauth.AuthorizationPreloginContinuationCommand) (oauth.AuthorizeResult, error) {
	return oauth.AuthorizeResult{}, oauth.ErrAccessDenied
}

type preloginHTTPVerification struct{ oidcReadSigning }

func (s *preloginHTTPVerification) VerificationSigningKey(_ context.Context, id string) (oauth.PublicSigningKey, error) {
	for _, key := range s.keys {
		if key.Kid == id {
			return key, nil
		}
	}
	return oauth.PublicSigningKey{}, oauth.ErrAccessDenied
}

func TestAuthorizationPreloginHTTPDeliversOriginalRealSignedContextAndSeparateCookie(t *testing.T) {
	var config oauth.Config
	c, browser, original, reader, _, _ := humanAuthorizationFixture(t, func(in *oauth.Config) { config = *in })
	c.Introspect, config.OwningClientIntrospection = false, false
	config.Discovery.IntrospectionEndpoint = ""
	client := config.Clients[0]
	client.ID, client.Public, client.AuthenticationMethod = "managed.AQEBAQEBAQEBAQEBAQEBAQ", true, "none"
	config.ManagedClients = &oauth.ManagedClientPolicy{Owner: client.Owner, TenantID: "tenant", Redirects: client.Redirects, Scopes: config.Scopes, PublicClients: true}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: config.Clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	native := &preloginHTTPNativeStore{humanAuthorizationStore: original, client: client, clock: config.Clock, key: key}
	core, err := oauth.NewService(config, oauth.Dependencies{Sessions: sessions, Store: native, Clients: native, OIDC: humanOIDCPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := oauth.NewSigningAuthority(config.Clock, 5*time.Minute)
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil || authority.AddKey("authorize-context", private) != nil {
		t.Fatal("existing signer unavailable", err)
	}
	public, err := authority.PublicKeys(t.Context())
	if err != nil || authority.Activate(public[0].Kid) != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningService(authority, &preloginHTTPVerification{oidcReadSigning{keys: public}})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := oauth.NewAuthorizationPreloginService(core, signing)
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: c.Rate.Shared, Namespace: "prelogin-issued-unit", IdentifierKey: [32]byte{1}, Now: c.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	c.Service = core
	feature, err := NewFeatureWithPublicAuthorizationPrelogin(t.Context(), c, browser, AuthorizationPreloginConfig{Service: selected, AuthRate: rate})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	router, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Original signed prelogin", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := humanAuthorizationRequest("")
	query := r.URL.Query()
	query.Set("client_id", client.ID)
	r.URL.RawQuery, r.RequestURI = query.Encode(), ""
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	var response struct {
		Outcome string    `json:"outcome"`
		Context string    `json:"authorize_context"`
		Expires time.Time `json:"expires_at"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Outcome != "login_required" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("original signed issuance was not delivered", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != session.OAuthAuthorizationPreAuthCookieName || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].MaxAge < 1 || cookies[0].MaxAge > 300 {
		t.Fatal("prelogin issuance changed ordinary session cookie or original custody")
	}
	proof, err := signing.VerifyAuthorizationContext(t.Context(), response.Context)
	if err != nil {
		t.Fatal("HTTP altered actual purpose-separated signed context", err)
	}
	bound, err := proof.Bindings()
	if err != nil || bound.Scope.ClientID != client.ID || bound.Request.State != query.Get("state") || bound.Request.CodeChallenge != query.Get("code_challenge") || !bound.ExpiresAt.Equal(response.Expires) || cookies[0].Expires.After(response.Expires) {
		t.Fatal("HTTP changed original request or renewed signed/cookie lifetime", err)
	}
	network, _ := identityhttp.NewNetworkResolver(c.Network)
	facts, err := network.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	withheld := httptest.NewRecorder()
	profile := &authorizationPreloginHTTPProfile{native: selected, rate: rate}
	profile.begin(withheld, r, func() time.Time { return time.Time{} }, config.Issuer.String(), oauth.AuthorizeRequest{TenantID: "tenant", Request: bound.Request, Network: facts.ClientIP().String()}, facts)
	if withheld.Code != http.StatusServiceUnavailable || len(withheld.Result().Cookies()) != 0 || strings.Contains(withheld.Body.String(), "authorize_context") {
		t.Fatal("invalid delivery clock returned original cookie/context", withheld.Code)
	}
}
