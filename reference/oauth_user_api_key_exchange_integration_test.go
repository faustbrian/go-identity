//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresOAuthUserAPIKeyExchangeJWTHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		apiKey: true, oauthUserAPIKeyExchange: true, oauthUserAPIKeyExchangeJWT: true, postgresBaseline: true,
	})
}

func TestReferencePostgresOAuthUserAPIKeyExchangeHTTPS(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		name := "fresh"
		if upgrade {
			name = "populated-upgrade"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				apiKey: true, apiKeyUpgrade: upgrade, oauthUserAPIKeyExchange: true, postgresBaseline: true,
			})
		})
	}
}

type referenceOAuthUserAPIKeyExchangePolicy struct{}

func (referenceOAuthUserAPIKeyExchangePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 {
		if r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == referenceOAuthUserAPIKeyClientID && r.Action == "identity.oauth-server.token" && r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		keyActor := r.Subject.Kind == authorization.SubjectAPIKey && r.Subject.ID != ""
		keyOwner := r.Resource.Type == "identity.user" && r.Resource.ID != ""
		if keyActor && keyOwner && (r.Action == "identity.oauth-server.token" || r.Action == "identity.oauth-server.revoke") {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		if keyActor && r.Action == "identity.command.query" && r.Resource.Type == "identity.command" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		if r.Subject.Kind == authorization.SubjectUser && r.Action == "invoice.write" && r.Resource.Type == "api-key" && r.Resource.ID == "reference-automation" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceAPIKeyPolicy{}).Decide(ctx, c)
}

type referenceOAuthUserAPIKeyExchangeFixture struct {
	client oauth.Client
	secret string
	// jwt selects RFC 9068 JWT access; prove activates the issuer's signing
	// key and checks each access token against the served JWKS key.
	jwt bool
}

func proveReferenceRetainedOAuthUserAPIKeyExchangeHistory(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, config reference.ReferenceConfig) {
	t.Helper()
	c.RetainOAuthUserAPIKeyExchangeHistorySchema = c.OAuthUserAPIKeyExchange.Schema
	c.OAuthUserAPIKeyExchange, c.HTTPOAuthUserAPIKeyExchange = nil, nil
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	checked, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"oauth-server/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != reference.MigrationCompatible || checked.Statuses[0].CurrentVersion != 8 {
		t.Fatal("disabled exchange lost the original native history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("retaining the disabled exchange history changed startup", err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal("compose Reference with exchange disabled", err)
	}
	for _, operation := range server.OpenAPI().Operations() {
		switch operation.Record.OperationID {
		case "identity.oauth-server.token", "identity.oauth-server.introspect", "identity.oauth-server.revoke":
			t.Fatal("disabled exchange retained advertised OAuth operations")
		}
	}
	listener := httptest.NewTLSServer(server.Handler())
	t.Cleanup(listener.Close)
	client := listener.Client()
	client.Timeout = 5 * time.Second
	for _, operation := range []string{"token", "introspect", "revoke"} {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, listener.URL+"/oauth2/"+operation, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("check disabled OAuth routes", err)
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 16<<10))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.StatusCode != http.StatusNotFound {
			t.Fatal("disabled exchange retained an OAuth route", operation, response.StatusCode)
		}
	}
}

const (
	referenceOAuthUserAPIKeyClientID    = "reference-user-key-client"
	referenceOAuthUserAPIKeyEnvironment = "reference-user-key"
	referenceOAuthUserAPIKeyResource    = "https://resource.reference.invalid"
)

func configureReferenceOAuthUserAPIKeySource(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if c.APIKey == nil {
		t.Fatal("USER-key exchange requires the actual selected API-key owner")
	}
	spec := c.APIKey.Configuration.Spec()
	spec.Issuer, spec.Environment, spec.Audience = origin, referenceOAuthUserAPIKeyEnvironment, referenceOAuthUserAPIKeyResource
	configuration, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	selected := *c.APIKey
	selected.Configuration = configuration
	c.APIKey = &selected
}

func configureReferenceOAuthUserAPIKeyExchange(t *testing.T, c *reference.StoreConfiguration, deps *reference.ReferenceDependencies, origin string) referenceOAuthUserAPIKeyExchangeFixture {
	t.Helper()
	if _, ok := deps.EnvelopeKeys.(*keyring.Provider); !ok {
		t.Fatal("USER-key exchange requires the actual fixture keyring")
	}
	issuer, err := oauth.NewIssuer(origin)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := oauth.NewPlatformOwner("deployment")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"invoice.read", "invoice.write"})
	if err != nil {
		t.Fatal(err)
	}
	client := oauth.Client{ID: referenceOAuthUserAPIKeyClientID, Owner: owner, Version: 1, AuthenticationMethod: "client_secret_basic", Resource: referenceOAuthUserAPIKeyResource, Redirects: []string{origin + "/oauth2/callback"}, Scopes: scopes.Scopes(), APIKeyExchange: true}
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal("fixture Basic custody unavailable")
	}
	secret, err := primitive.NewSecret([]byte(wire))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewClientSecretVerifier(client.ID, client.Version, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	var tokenMaterial, intent [32]byte
	for _, key := range [][]byte{tokenMaterial[:], intent[:]} {
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		defer clear(key)
	}
	tokenKey, err := oauth.NewTokenDigestKey(1, tokenMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	protocol := oauth.Config{AccessFormat: oauth.AccessFormatOpaque,
		Issuer: issuer, Environment: referenceOAuthUserAPIKeyEnvironment, Resource: client.Resource, Scopes: scopes,
		Clients: []oauth.Client{client}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		APIKeyExchange: &oauth.APIKeyExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Millisecond},
		Discovery:      oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: origin + "/oauth2/authorize", TokenEndpoint: origin + "/oauth2/token", RevocationEndpoint: origin + "/oauth2/revoke", IntrospectionEndpoint: origin + "/oauth2/introspect"},
		Clock:          clock.System{}, MaximumDuration: 4 * time.Second, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	}
	c.OAuthUserAPIKeyExchange = &reference.OAuthUserAPIKeyExchangeConfiguration{AccessSubjectKey: [32]byte{0x5a, 0x21},
		Protocol: protocol, Schema: "oauth_store", TenantID: otpTenant, ClientPolicyNamespace: "reference-user-key-clients",
		TokenKeys: []oauth.TokenDigestKey{tokenKey}, ActiveTokenKeyVersion: 1, IntentKey: intent, ActiveEnvelopeKeyID: "issue-envelope",
		ResourceVerification: &oauth.ResourceVerificationConfig{Issuer: issuer, Environment: referenceOAuthUserAPIKeyEnvironment, TenantID: otpTenant, ClientID: client.ID, ClientVersion: client.Version, Resource: client.Resource, Scopes: scopes, Clock: clock.System{}, MaximumDuration: 2 * time.Second},
	}
	c.HTTPOAuthUserAPIKeyExchange = &reference.HTTPOAuthUserAPIKeyExchangeConfiguration{Token: true, Introspect: true, Revoke: true, Namespace: "reference-user-key"}
	return referenceOAuthUserAPIKeyExchangeFixture{client: client, secret: wire}
}

func (f referenceOAuthUserAPIKeyExchangeFixture) install(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	source, err := stores.OAuthUserAPIKeyExchangeMigrationSource()
	if err != nil {
		t.Fatal("select actual native USER-key exchange history", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.OAuthUserAPIKeyExchangeMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply actual native USER-key exchange history", err)
	}
}

func (f referenceOAuthUserAPIKeyExchangeFixture) bootstrap(t *testing.T, ctx context.Context, stores reference.StoreSet) {
	t.Helper()
	request := &http.Request{Header: make(http.Header)}
	request.SetBasicAuth(url.QueryEscape(f.client.ID), url.QueryEscape(f.secret))
	basic, err := oauth.ParseClientAuthentication(request.Header.Values("Authorization"))
	if err != nil {
		t.Fatal("parse original fixture Basic custody", err)
	}
	if err := stores.BootstrapOAuthUserAPIKeyExchangeClient(ctx, oauth.IntrospectRequest{ClientID: f.client.ID, ClientAuthentication: basic}); err != nil {
		t.Fatal("bootstrap actual selected USER-key client registration", err)
	}
}

func (f referenceOAuthUserAPIKeyExchangeFixture) prove(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, client *http.Client, base, origin string, caller apikey.Authentication) {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Host == "" {
		t.Fatal("fixture issuer authority unavailable")
	}
	var verifyAccess func(*testing.T, string)
	if f.jwt {
		verifyAccess = activateReferenceUserKeyJWT(t, ctx, features, client, base, issuer.Host, origin, f.client.ID, f.client.Resource)
	}
	authorize, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/oauth2/authorize", nil)
	if err != nil {
		t.Fatal(err)
	}
	authorize.Host = issuer.Host
	response, err := client.Do(authorize)
	if err != nil {
		t.Fatal("check unselected browser authorization route", err)
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusNotFound {
		t.Fatal("USER-key exchange exposed unselected browser authorization")
	}
	callExpect := func(path, contentType string, body []byte, basic bool, idempotency string, status int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		// The selected graph listens on a second local TLS port, while the
		// deployment Host must still match the exact configured issuer.
		request.Host = issuer.Host
		request.Header.Set("Content-Type", contentType)
		request.Header.Set("Origin", origin)
		if basic {
			request.SetBasicAuth(url.QueryEscape(f.client.ID), url.QueryEscape(f.secret))
		} else {
			request.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
		}
		if idempotency != "" {
			request.Header.Set("Idempotency-Key", idempotency)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual Reference USER-key exchange HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 131072 || response.StatusCode != status {
			t.Fatal("Reference USER-key exchange response", path, response.StatusCode)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(f.secret)) || bytes.Contains(payload, []byte(caller.Bearer.Token())) {
			t.Fatal("Reference USER-key exchange response custody")
		}
		return payload
	}
	call := func(path, contentType string, body []byte, basic bool, idempotency string) []byte {
		t.Helper()
		return callExpect(path, contentType, body, basic, idempotency, http.StatusOK)
	}
	keyCall := func(action, idempotency string, input any) []byte {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return call("/v1/apikey/"+action, "application/json", body, false, idempotency)
	}
	oauthCall := func(action string, form url.Values) []byte {
		return call("/oauth2/"+action, "application/x-www-form-urlencoded", []byte(form.Encode()), true, "")
	}
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	var created struct {
		Committed bool   `json:"committed"`
		Secret    string `json:"secret"`
		Key       struct {
			ID      apikey.KeyID `json:"id"`
			Version uint64       `json:"version"`
		} `json:"key"`
	}
	createdBody := keyCall("create", "reference-oauth-user-key-create", map[string]any{"name": "Reference OAuth source", "permissions": []string{"invoice.read", "invoice.write"}, "expiresAt": expires})
	if json.Unmarshal(createdBody, &created) != nil || !created.Committed || created.Secret == "" || created.Key.ID == "" {
		t.Fatal("genuine Reference source-key creation")
	}
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	source, err := keys.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: created.Key.ID})
	if err != nil || source.Record.Owner.Spec().Kind != apikey.OwnerUser || source.Record.Owner.Spec().UserID == "" {
		t.Fatal("genuine source lost its USER owner", err)
	}
	type tokenReply struct {
		AccessToken     string `json:"access_token"`
		TokenType       string `json:"token_type"`
		IssuedTokenType string `json:"issued_token_type"`
		Scope           string `json:"scope"`
		ExpiresIn       int    `json:"expires_in"`
		RefreshToken    string `json:"refresh_token"`
		IDToken         string `json:"id_token"`
	}
	exchangeForm := func(subject, subjectType, scope string) []byte {
		return []byte(url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {subject}, "subject_token_type": {subjectType}, "requested_token_type": {oauth.AccessTokenType}, "resource": {f.client.Resource}, "scope": {scope}}.Encode())
	}
	exchange := func(subject, subjectType, scope, key string) tokenReply {
		t.Helper()
		payload := call("/oauth2/token", "application/x-www-form-urlencoded", exchangeForm(subject, subjectType, scope), true, key)
		var result tokenReply
		if json.Unmarshal(payload, &result) != nil || result.AccessToken == "" || result.AccessToken == subject || result.TokenType != "Bearer" || result.IssuedTokenType != oauth.AccessTokenType || result.Scope != scope || result.ExpiresIn < 1 || result.ExpiresIn > 60 || result.RefreshToken != "" || result.IDToken != "" {
			t.Fatal("USER-key exchange lost bounded access-only authority")
		}
		if verifyAccess != nil {
			verifyAccess(t, result.AccessToken)
		}
		return result
	}
	const rootRequest = "reference-oauth-exchange-root-original"
	const childRequest = "reference-oauth-exchange-child-original"
	root := exchange(created.Secret, oauth.APIKeyTokenType, "invoice.read invoice.write", rootRequest)
	child := exchange(root.AccessToken, oauth.AccessTokenType, "invoice.read", childRequest)
	if child.ExpiresIn > root.ExpiresIn {
		t.Fatal("child access outlived its parent")
	}
	introspect := func(token, scopes string, active bool) string {
		t.Helper()
		payload := oauthCall("introspect", url.Values{"token": {token}, "token_type_hint": {"access_token"}})
		var result struct {
			Active   bool   `json:"active"`
			Subject  string `json:"sub"`
			ClientID string `json:"client_id"`
			Scope    string `json:"scope"`
			Audience string `json:"aud"`
			Issuer   string `json:"iss"`
			Expires  int64  `json:"exp"`
		}
		if json.Unmarshal(payload, &result) != nil || result.Active != active {
			t.Fatal("owning-client introspection state")
		}
		if !active {
			var fields map[string]json.RawMessage
			if json.Unmarshal(payload, &fields) != nil || len(fields) != 1 || string(fields["active"]) != "false" {
				t.Fatal("inactive introspection retained metadata")
			}
			return ""
		}
		if owner := string(source.Record.Owner.Spec().UserID); len(result.Subject) != 43 || strings.Contains(result.Subject, owner) || result.ClientID != f.client.ID || result.Scope != scopes || result.Audience != f.client.Resource || result.Issuer != origin || result.Expires <= time.Now().Unix() || result.Expires > expires.Unix() {
			t.Fatal("introspection lost USER owner, Basic caller or resource binding")
		}
		return result.Subject
	}
	subject := introspect(root.AccessToken, root.Scope, true)
	if introspect(child.AccessToken, child.Scope, true) != subject {
		t.Fatal("child access changed the USER owner's keyed access subject")
	}
	// The external consumer pins the opaque access format, so JWT access runs
	// natively and says so.
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_USER_API_KEY_EXCHANGE_BINARY") != "" && f.jwt {
		t.Log("JWT access: external USER-key exchange consumer skipped; it pins the opaque access format")
	}
	if binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_USER_API_KEY_EXCHANGE_BINARY"); binary != "" && !f.jwt {
		if !referenceAdminInventoryLoopbackOrigin(base) || !referenceAdminInventoryLoopbackOrigin(origin) || response.TLS == nil ||
			len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
			t.Fatal("invalid isolated USER-key exchange consumer endpoint or trust")
		}
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
		// The consumer borrows this actual issued USER key and configured Basic
		// identity. Its one access result never returns through the stdin bridge.
		// The access subject is the keyed one observed above, never the user ID.
		runExternalPasswordSessionConsumer(t, ctx, binary, "^TestReferenceOAuthUserAPIKeyExchangeLoopback$",
			"IDENTITYTEST_REFERENCE_OAUTH_USER_API_KEY_EXCHANGE_STDIN=1", "identitytest USER-key exchange verified", struct {
				Origin, ReferenceOrigin, Certificate, ClientID, ClientSecret, APIKey, Scope, Resource, RequestKey, UserID, AccessSubject string
			}{base, origin, string(certificate), f.client.ID, f.secret, created.Secret, "invoice.read", f.client.Resource,
				"reference-oauth-user-key-external-original", string(source.Record.Owner.Spec().UserID), subject})
	}
	repeated := func(subject, subjectType, scope, key, code string) {
		t.Helper()
		payload := callExpect("/oauth2/token", "application/x-www-form-urlencoded", exchangeForm(subject, subjectType, scope), true, key, http.StatusBadRequest)
		var fields map[string]string
		if json.Unmarshal(payload, &fields) != nil || len(fields) != 1 || fields["error"] != code {
			t.Fatal("original exchange retry did not settle without disclosing credentials")
		}
	}
	// Repeat the original wire operation as a client that did not retain the
	// first response would. Never reveal or generate a replacement access token.
	repeated(created.Secret, oauth.APIKeyTokenType, root.Scope, rootRequest, "invalid_grant")
	repeated(root.AccessToken, oauth.AccessTokenType, child.Scope, childRequest, "invalid_grant")
	repeated(created.Secret, oauth.APIKeyTokenType, child.Scope, rootRequest, "invalid_request")
	var rootLineage oauth.UserAPIKeyResourceLineage
	for i, token := range []tokenReply{root, child} {
		principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		lineage := principal.Lineage()
		if err != nil || principal.RequireScope("invoice.read") != nil {
			t.Fatal("actual resource verification could not authorize its selected scope", err)
		}
		if principal.Owner().Spec() != source.Record.Owner.Spec() || principal.APIKeyActor() != created.Key.ID || principal.TenantID() != otpTenant || principal.ClientID() != f.client.ID || principal.ClientVersion() != f.client.Version || principal.Resource() != f.client.Resource {
			t.Fatal("actual resource verification changed owner, actor, caller or resource")
		}
		if lineage.RootID != source.Record.RootID || lineage.RootVersion != source.Record.RootVersion || lineage.Depth != uint8(i+1) {
			t.Fatal("actual resource verification changed original root or exchange depth")
		}
		if !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) {
			t.Fatal("actual resource verification exceeded its original evidence deadline")
		}
		if i == 0 {
			rootLineage = lineage
			if lineage.ParentID != string(created.Key.ID) || lineage.ParentTokenType != oauth.APIKeyTokenType {
				t.Fatal("first access lost original key parent")
			}
		} else if lineage.ParentID != rootLineage.TokenID || lineage.ParentTokenType != oauth.AccessTokenType {
			t.Fatal("narrower child lost its actual OAuth parent")
		}
	}
	if body := oauthCall("revoke", url.Values{"token": {child.AccessToken}, "token_type_hint": {"access_token"}}); len(body) != 0 {
		t.Fatal("owning-client revocation returned a body")
	}
	introspect(child.AccessToken, "", false)
	introspect(root.AccessToken, root.Scope, true)
	survivor := exchange(root.AccessToken, oauth.AccessTokenType, "invoice.read", "reference-oauth-exchange-second-child")
	introspect(survivor.AccessToken, survivor.Scope, true)
	unchanged, err := keys.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: created.Key.ID})
	if err != nil || unchanged.Record.Status != apikey.KeyActive || unchanged.Record.Version != source.Record.Version || unchanged.Record.AuthorityVersion != source.Record.AuthorityVersion || !slices.Equal(unchanged.Record.Grant, source.Record.Grant) {
		t.Fatal("delegation changed the active source grant", err)
	}
	var revoked struct {
		Committed bool `json:"committed"`
	}
	if json.Unmarshal(keyCall("delete", "reference-oauth-user-key-revoke", map[string]any{"keyID": created.Key.ID, "expectedVersion": source.Record.Version}), &revoked) != nil || !revoked.Committed {
		t.Fatal("genuine original source-key withdrawal")
	}
	for _, token := range []tokenReply{root, survivor} {
		introspect(token.AccessToken, "", false)
		principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		if !errors.Is(err, oauth.ErrInvalidResourceToken) || principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != "" {
			t.Fatal("withdrawn key descendant retained resource authority", err)
		}
	}
	current, err := keys.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: created.Key.ID})
	if err != nil || current.Record.Status != apikey.KeyRevoked || len(current.Record.Grant) != 0 || current.Record.Version != source.Record.Version+1 || current.Record.Name != source.Record.Name {
		t.Fatal("source withdrawal did not retain the revocation tombstone", err)
	}
}

// configureReferenceOAuthUserAPIKeyExchangeJWT selects RFC 9068 JWT access for
// the USER API-key exchange issuer.
func configureReferenceOAuthUserAPIKeyExchangeJWT(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	authority, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthUserAPIKeyExchange.Protocol.AccessFormat = oauth.AccessFormatJWT
	c.OAuthUserAPIKeyExchange.Protocol.Discovery.JWKSURI = origin + "/.well-known/jwks.json"
	c.OAuthUserAPIKeyExchange.AccessSigning = authority
	c.HTTPOAuthUserAPIKeyExchange.EmergencyMaximumKeys = 64
	c.HTTPOAuthUserAPIKeyExchange.Degraded = func(context.Context, identityhttp.SafeRateEvent) error { return nil }
}
