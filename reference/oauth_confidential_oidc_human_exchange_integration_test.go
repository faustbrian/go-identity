//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	op "github.com/faustbrian/go-oauth-server/oidc"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	password "github.com/faustbrian/go-password/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const referenceHumanExchangeClient = "reference-human-code-client"
const referenceHumanExchangeNamespace = "reference-human-code-clients"

func TestReferencePostgresConfidentialOIDCConfiguredHumanExchangeHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCHumanExchange: true,
	})
}

type referenceHumanExchangePolicy struct {
	browser *referenceConfidentialOIDCPolicy
}

func (p referenceHumanExchangePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectServiceAccount &&
		r.Subject.ID == referenceHumanExchangeClient && r.Action == "identity.oauth-server.token" &&
		r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.oauth-server.token" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return p.browser.Decide(ctx, c)
}

type referenceHumanExchangeFixture struct {
	client oauth.Client
	secret string
}

func configureReferenceConfidentialOIDCHumanExchange(t *testing.T, c *reference.StoreConfiguration) referenceHumanExchangeFixture {
	t.Helper()
	p := &c.OAuthConfidentialOIDC.Protocol
	selected := p.Clients[0]
	selected.ID, selected.HumanCodeExchange = referenceHumanExchangeClient, true
	secret, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := secret.Reveal()
	if err != nil {
		t.Fatal("configured human client secret unavailable")
	}
	material, err := password.NewSecret([]byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier(selected.ID, selected.Version, material)
	material.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	// Retain the ordinary configured client and managed OIDC ceiling unchanged.
	// Only this genuine configured Basic registration selects human delegation.
	p.Clients = append(p.Clients, selected)
	p.ClientSecrets = append(p.ClientSecrets, verifier)
	p.HumanCodeExchange = &oauth.HumanCodeExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Second}
	p.OwningClientIntrospection = true
	p.Discovery.IntrospectionEndpoint = p.Issuer.String() + "/oauth2/introspect"
	if _, err := p.Validated(); err != nil {
		t.Fatal("native configured human selection is invalid", err)
	}
	return referenceHumanExchangeFixture{client: selected, secret: wire}
}

func composeReferenceConfidentialOIDCHumanExchange(c reference.StoreConfiguration, deps reference.ReferenceDependencies) (reference.StoreSet, error) {
	defaultStores, defaultErr := reference.ComposeStores(c, deps)
	if defaultErr == nil {
		_ = defaultStores.Close(context.Background())
		return reference.StoreSet{}, errors.New("default composer unexpectedly selected human exchange")
	}
	var invalid identity.InvalidInputError
	if !errors.As(defaultErr, &invalid) || invalid.Field != "reference_oauth_confidential_oidc" {
		return reference.StoreSet{}, defaultErr
	}
	return reference.ComposeStoresWithOAuthConfidentialOIDCHumanExchange(c, deps, referenceHumanExchangeNamespace)
}

func referenceHumanExchangeNativeStore(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) (*oauthpg.Store, *oauth.Service, *op.Service) {
	t.Helper()
	keys, ok := deps.EnvelopeKeys.(*keyring.Provider)
	if !ok {
		t.Fatal("native human bootstrap requires the original fixture keyring")
	}
	p := c.OAuthConfidentialOIDC
	native := c.Session.Native
	native.Validation.Clock = native.Execution.Clock
	profile := sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
		Profile: sessionpg.IdentifierAdmissionConfig(native.Execution.Profile), Validation: native.Validation}
	counters := p.Counters
	counterKeys := c.Velocity.Native.Keys
	// The PostgreSQL-only selector clears Velocity; use the same retained keys
	// that composeDurableAdmission supplies to the production issuer owner.
	if c.DurableAdmission != nil {
		counterKeys = c.DurableAdmission.Keys
	}
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters.CommandCounters.Policy, Keys: counterKeys}
	store, err := oauthpg.NewBearerUserInfoStore(deps.PostgreSQL, oauthpg.Config{
		AccessSubjectSource: oauthpg.AccessSubjectProjected,
		Schema:              p.Schema, Protocol: p.Protocol, Session: profile, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion, IntentKey: p.IntentKey,
		ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: p.Coordinator, RequestKeys: p.RequestKeys,
		PolicyID: p.PolicyID, Counters: counters, ConsentManagement: true, ClientSecretRotation: true,
		HumanCodeExchangeClientNamespace: referenceHumanExchangeNamespace,
	}, keys)
	if err != nil {
		t.Fatal("construct the original native issuer owner for trusted bootstrap", err)
	}
	primary, err := sessionpg.NewSessionService(deps.PostgreSQL, profile)
	if err != nil {
		t.Fatal("construct the original native session reader", err)
	}
	service, err := oauth.NewService(p.Protocol, oauth.Dependencies{Store: store, Sessions: primary, Clients: store})
	if err != nil {
		t.Fatal("construct native owning-client introspection", err)
	}
	// The projected subject source needs the same OIDC child as the issuer, so
	// introspection reports the ID token's sub, never the raw user ID.
	signing, err := oauth.NewSigningService(p.SigningAuthority, store)
	if err != nil {
		t.Fatal(err)
	}
	issuer := p.Protocol.Issuer.String()
	child, err := op.NewService(op.Config{Issuer: p.Protocol.Issuer, JWKSURI: issuer + "/.well-known/jwks.json", UserInfoEndpoint: issuer + "/oauth2/userinfo",
		Signing: signing, SubjectKey: p.SubjectKey, Clock: p.Protocol.Clock, MaximumDuration: p.Protocol.MaximumDuration}, service)
	if err != nil {
		t.Fatal("construct the native OIDC child for introspection", err)
	}
	composed, err := service.WithOIDC(child)
	if err != nil {
		t.Fatal(err)
	}
	return store, composed, child
}

// referenceHumanExchangeFactor runs the configured human flow from a
// password/MFA session instead of a single-factor one: it skips the managed
// OIDC trial, and after the first exchange it disables the session's factor
// and requires the same exchange to be refused.
type referenceHumanExchangeFactor struct {
	disable func()
}

func proveReferenceConfidentialOIDCHumanExchangeHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, csrf string, user identity.UserID, fixture referenceHumanExchangeFixture, factor ...referenceHumanExchangeFactor) {
	t.Helper()
	if len(factor) > 1 {
		t.Fatal("ambiguous human exchange factor proof")
	}
	if len(factor) == 0 {
		// Exercise actual managed OIDC registration, consent, S256 code issuance and
		// refresh rotation on this same endpoint before the configured human flow.
		proveReferenceConfidentialOIDCHTTPS(t, ctx, c, features, client, origin, cookies, csrf)
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	type requestCustody struct{ basic, browser bool }
	call := func(method, path, body string, custody requestCustody, want int) ([]byte, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if custody.basic {
			req.SetBasicAuth(fixture.client.ID, fixture.secret)
		}
		if custody.browser {
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			if method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", origin)
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("local configured human HTTPS request failed")
		}
		defer resp.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s returned %d; want %d", method, req.URL.Path, resp.StatusCode, want)
		}
		return wire, resp.Header
	}
	discoveryWire, _ := call(http.MethodGet, "/.well-known/openid-configuration", "", requestCustody{}, http.StatusOK)
	var discovery struct {
		Issuer                string   `json:"issuer"`
		TokenEndpoint         string   `json:"token_endpoint"`
		IntrospectionEndpoint string   `json:"introspection_endpoint"`
		Grants                []string `json:"grant_types_supported"`
		Methods               []string `json:"token_endpoint_auth_methods_supported"`
	}
	if json.Unmarshal(discoveryWire, &discovery) != nil || discovery.Issuer != origin || discovery.TokenEndpoint != origin+"/oauth2/token" ||
		discovery.IntrospectionEndpoint != origin+"/oauth2/introspect" ||
		!slices.Equal(discovery.Grants, []string{"authorization_code", "refresh_token", string(oauth.TokenExchangeGrant)}) ||
		!slices.Equal(discovery.Methods, []string{"client_secret_basic"}) {
		t.Fatal("same-issuer discovery did not preserve the explicitly mounted code, refresh and human exchange profile")
	}
	verifier := strings.Repeat("h", 43)
	challenge, err := oauth.S256Challenge(verifier)
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{"response_type": {"code"}, "scope": {"identity:read"}, "client_id": {fixture.client.ID},
		"redirect_uri": {referenceOIDCRedirect}, "resource": {fixture.client.Resource}, "state": {"configured-human"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	wire, _ := call(http.MethodGet, "/oauth2/authorize?"+query.Encode(), "", requestCustody{browser: true}, http.StatusOK)
	var interaction struct{ Outcome, Continuation string }
	if json.Unmarshal(wire, &interaction) != nil || interaction.Outcome != "consent_required" || interaction.Continuation == "" {
		t.Fatal("genuine password session did not receive configured human consent")
	}
	approval, err := json.Marshal(map[string]any{"client_id": fixture.client.ID, "continuation": interaction.Continuation, "approve": true})
	if err != nil {
		t.Fatal(err)
	}
	_, headers := call(http.MethodPost, "/oauth2/continue", string(approval), requestCustody{browser: true}, http.StatusSeeOther)
	redirect, err := url.Parse(headers.Get("Location"))
	if err != nil || redirect.Scheme != "https" || redirect.Host != "rp.example" || redirect.Path != "/callback" ||
		redirect.Query().Get("state") != "configured-human" || redirect.Query().Get("iss") != origin || redirect.Query().Get("code") == "" {
		t.Fatal("configured human consent lost its original callback binding")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {redirect.Query().Get("code")},
		"redirect_uri": {referenceOIDCRedirect}, "code_verifier": {verifier}}
	type tokenResult struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		ID        string `json:"id_token"`
		ExpiresIn int64  `json:"expires_in"`
	}
	wire, _ = call(http.MethodPost, "/oauth2/token", form.Encode(), requestCustody{basic: true}, http.StatusOK)
	var source tokenResult
	if json.Unmarshal(wire, &source) != nil || len(source.Access) != 43 || source.Refresh == "" || source.ID != "" || source.ExpiresIn <= 0 {
		t.Fatal("configured S256 code did not issue ordinary opaque access and refresh")
	}
	credential := &http.Request{Header: make(http.Header)}
	credential.SetBasicAuth(fixture.client.ID, fixture.secret)
	basic, err := oauth.ParseClientAuthentication([]string{credential.Header.Get("Authorization")})
	if err != nil {
		t.Fatal(err)
	}
	native, introspection, oidcChild := referenceHumanExchangeNativeStore(t, c, deps)
	// The ID token's sub for this human and client: the same projection the
	// issuer's OIDC child applies, which introspection must report.
	protocol := c.OAuthConfidentialOIDC.Protocol
	idTokenSubject, err := oidcChild.AccessSubject(oauth.OIDCClaimsInput{Issuer: protocol.Issuer, Environment: protocol.Environment,
		TenantID: protocol.ManagedClients.TenantID, UserID: user, ClientID: fixture.client.ID})
	if err != nil || idTokenSubject == "" || idTokenSubject == string(user) {
		t.Fatal("ID token subject projection unavailable", err)
	}
	if err := native.BootstrapHumanCodeExchangeClient(ctx, oauth.IntrospectRequest{
		ClientID: fixture.client.ID, ClientAuthentication: basic, Token: source.Access,
	}); err != nil {
		t.Fatal("trusted native bootstrap did not accept the actually issued source", err)
	}
	exchange := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {source.Access},
		"subject_token_type": {string(oauth.AccessTokenType)}, "resource": {fixture.client.Resource}, "scope": {"identity:read"}}
	wire, headers = call(http.MethodPost, "/oauth2/token", exchange.Encode(), requestCustody{basic: true}, http.StatusOK)
	var child struct {
		Access     string `json:"access_token"`
		Type       string `json:"token_type"`
		IssuedType string `json:"issued_token_type"`
		ExpiresIn  int64  `json:"expires_in"`
		Scope      string `json:"scope"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(wire, &child) != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 5 ||
		len(child.Access) != 43 || child.Access == source.Access || child.Type != "Bearer" || child.IssuedType != string(oauth.AccessTokenType) ||
		child.Scope != "identity:read" || child.ExpiresIn <= 0 || child.ExpiresIn > source.ExpiresIn || child.ExpiresIn > 300 ||
		headers.Get("Cache-Control") != "no-store" || headers.Get("Pragma") != "no-cache" || headers.Get("Set-Cookie") != "" {
		t.Fatal("human exchange did not return the exact bounded standard access-only response")
	}
	for _, access := range []string{source.Access, child.Access} {
		observed, err := introspection.Introspect(ctx, oauth.IntrospectRequest{ClientID: fixture.client.ID, ClientAuthentication: basic, Token: access})
		if err != nil || !observed.Active || observed.Subject != idTokenSubject || observed.ClientID != fixture.client.ID ||
			observed.Resource != fixture.client.Resource || !slices.Equal(observed.Scopes, []string{"identity:read"}) {
			t.Fatal("native original authority did not retain the actual human, caller, target and scopes", err)
		}
	}
	proveReferenceConfidentialOIDCHumanExchangeHTTPIntrospection(t, ctx, client, origin, fixture, idTokenSubject, source.Access, child.Access)
	if len(factor) == 1 {
		// The exchange fences the source session's second factor in its Work:
		// once that factor is disabled the same subject token no longer
		// exchanges, and no access token is issued.
		factor[0].disable()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/token", strings.NewReader(exchange.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(fixture.client.ID, fixture.secret)
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("local configured human HTTPS request failed")
		}
		defer resp.Body.Close()
		var refused struct {
			Error  string `json:"error"`
			Access string `json:"access_token"`
		}
		if resp.StatusCode != http.StatusBadRequest || json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&refused) != nil || refused.Error != "invalid_grant" || refused.Access != "" {
			t.Fatal("human exchange survived a disable of the source session's second factor", resp.StatusCode, refused.Error)
		}
		return
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {source.Refresh}}
	wire, _ = call(http.MethodPost, "/oauth2/token", refresh.Encode(), requestCustody{basic: true}, http.StatusOK)
	var rotated tokenResult
	if json.Unmarshal(wire, &rotated) != nil || rotated.Access == "" || rotated.Access == source.Access ||
		rotated.Refresh == "" || rotated.Refresh == source.Refresh || rotated.ID != "" {
		t.Fatal("human exchange selection changed ordinary configured refresh rotation")
	}
	// Membership-aware human delegation remains owned by its separate native
	// profile; this configured-user witness makes no organization membership claim.
}
