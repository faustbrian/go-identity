//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	organization "github.com/faustbrian/go-organization"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresOAuthOrganizationAPIKeyExchangeJWTHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organizationKey: true, oauthOrganizationAPIKeyExchange: true, oauthOrganizationAPIKeyExchangeJWT: true, postgresBaseline: true,
	})
}

func TestReferencePostgresOAuthOrganizationAPIKeyExchangeHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organizationKey: true, oauthOrganizationAPIKeyExchange: true, postgresBaseline: true,
	})
}

const (
	referenceOAuthOrganizationAPIKeyClientID    = "reference-organization-key-client"
	referenceOAuthOrganizationAPIKeyEnvironment = "reference-organization-key"
	referenceOAuthOrganizationAPIKeyResource    = "https://organization-resource.reference.invalid"
)

type referenceOAuthOrganizationAPIKeyExchangePolicy struct{}

func (referenceOAuthOrganizationAPIKeyExchangePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 {
		clientAdmission := r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == referenceOAuthOrganizationAPIKeyClientID &&
			r.Action == "identity.oauth-server.token" && r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)
		keyActor := r.Subject.Kind == authorization.SubjectAPIKey && r.Subject.ID != ""
		keyOperation := keyActor && r.Resource.Type == "identity.anonymous-flow" && r.Resource.ID != "" &&
			(r.Action == "identity.oauth-server.token" || r.Action == "identity.oauth-server.revoke")
		keyRecovery := keyActor && r.Action == "identity.command.query" && r.Resource.Type == "identity.command"
		grantWrite := (r.Subject.Kind == authorization.SubjectUser || keyActor) && r.Action == "invoice.write" &&
			(r.Resource.Type == "organization-api-key" || r.Resource.Type == "api-key" && r.Resource.ID == "reference-automation")
		if clientAdmission || keyOperation || keyRecovery || grantWrite {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceOrganizationKeyPolicy{}).Decide(ctx, c)
}

type referenceOAuthOrganizationAPIKeyExchangeFixture struct {
	client oauth.Client
	secret string
	// jwt selects RFC 9068 JWT access; install also applies the signing step.
	jwt bool
}

func configureReferenceOAuthOrganizationAPIKeySource(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if c.APIKey == nil || !c.APIKey.OrganizationOwned {
		t.Fatal("organization exchange requires the actual organization-key owner")
	}
	spec := c.APIKey.Configuration.Spec()
	spec.Issuer, spec.Environment, spec.Audience = origin, referenceOAuthOrganizationAPIKeyEnvironment, referenceOAuthOrganizationAPIKeyResource
	configuration, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	selected := *c.APIKey
	selected.Configuration = configuration
	c.APIKey = &selected
}

func configureReferenceOAuthOrganizationAPIKeyExchange(t *testing.T, c *reference.StoreConfiguration, deps reference.ReferenceDependencies, origin string, orgID apikey.OrganizationID) referenceOAuthOrganizationAPIKeyExchangeFixture {
	t.Helper()
	if _, ok := deps.EnvelopeKeys.(*keyring.Provider); !ok {
		t.Fatal("organization exchange requires the actual fixture keyring")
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
	client := oauth.Client{ID: referenceOAuthOrganizationAPIKeyClientID, Owner: owner, Version: 1,
		AuthenticationMethod: "client_secret_basic", Resource: referenceOAuthOrganizationAPIKeyResource,
		Redirects: []string{origin + "/oauth2/callback"}, Scopes: scopes.Scopes(), APIKeyExchange: true}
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
		Issuer: issuer, Environment: referenceOAuthOrganizationAPIKeyEnvironment, Resource: client.Resource, Scopes: scopes,
		Clients: []oauth.Client{client}, ClientSecrets: []oauth.ClientSecretVerifier{verifier}, OwningClientIntrospection: true,
		APIKeyExchange: &oauth.APIKeyExchangePolicy{MaximumDepth: 4, ClockUncertainty: time.Millisecond},
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: origin + "/oauth2/authorize",
			TokenEndpoint: origin + "/oauth2/token", RevocationEndpoint: origin + "/oauth2/revoke", IntrospectionEndpoint: origin + "/oauth2/introspect"},
		Clock: clock.System{}, MaximumDuration: 4 * time.Second, CodeTTL: time.Minute,
		ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour,
	}
	c.OAuthOrganizationAPIKeyExchange = &reference.OAuthOrganizationAPIKeyExchangeConfiguration{AccessSubjectKey: [32]byte{0x5a, 0x21},
		Protocol: protocol, Schema: "oauth_store", TenantID: otpTenant, OrganizationID: orgID,
		ClientPolicyNamespace: "reference-organization-key-clients", TokenKeys: []oauth.TokenDigestKey{tokenKey},
		ActiveTokenKeyVersion: 1, IntentKey: intent, ActiveEnvelopeKeyID: "issue-envelope",
		ResourceVerification: &oauth.OrganizationResourceVerificationConfig{OrganizationID: orgID,
			Verification: oauth.ResourceVerificationConfig{Issuer: issuer, Environment: referenceOAuthOrganizationAPIKeyEnvironment,
				TenantID: otpTenant, ClientID: client.ID, ClientVersion: client.Version, Resource: client.Resource,
				Scopes: scopes, Clock: clock.System{}, MaximumDuration: 2 * time.Second}},
	}
	c.HTTPOAuthOrganizationAPIKeyExchange = &reference.HTTPOAuthOrganizationAPIKeyExchangeConfiguration{
		Token: true, Introspect: true, Revoke: true, Namespace: "reference-organization-key",
	}
	return referenceOAuthOrganizationAPIKeyExchangeFixture{client: client, secret: wire}
}

func (f referenceOAuthOrganizationAPIKeyExchangeFixture) install(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	source, err := stores.OAuthOrganizationAPIKeyExchangeMigrationSource()
	if err != nil {
		t.Fatal("select actual native organization exchange history", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// The native organization suffix extends the original USER ledger; it does
	// not install the shared prefix under a second migration namespace.
	backend, err = backend.ForNamespace(reference.OAuthUserAPIKeyExchangeMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply actual native organization exchange history", err)
	}
	if f.jwt {
		// The JWT access signing step is Reference-applied, apart from the
		// native exchange ledger, and bootstrap requires it.
		// The plan names the whole selected graph; only the signing step is
		// still pending.
		planned, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres",
			"identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity",
			"rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "organization/postgres", "identity/apikey/postgres", "oauth-server/postgres"}})
		if err != nil {
			t.Fatal("plan the organization exchange signing step", err)
		}
		key, err := identity.NewIdempotencyKey([]byte("organization-exchange-signing-apply"))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := stores.ReferenceMigrationApply(ctx, reference.ReferenceMigrationApplyRequest{CommandID: "migration_org_signing_0001", Plan: planned.Plan, IdempotencyKey: key}); err != nil || out.Result.State() != reference.MigrationApplied {
			t.Fatal("apply the organization exchange signing step", err)
		}
	}
	request := &http.Request{Header: make(http.Header)}
	request.SetBasicAuth(url.QueryEscape(f.client.ID), url.QueryEscape(f.secret))
	basic, err := oauth.ParseClientAuthentication(request.Header.Values("Authorization"))
	if err != nil {
		t.Fatal("parse original fixture Basic custody", err)
	}
	if err := stores.BootstrapOAuthOrganizationAPIKeyExchangeClient(ctx, oauth.IntrospectRequest{ClientID: f.client.ID, ClientAuthentication: basic}); err != nil {
		t.Fatal("bootstrap actual selected organization client registration", err)
	}
}

// Registration and verification stay with the existing live baseline. The
// genuine organization is created before the OAuth graph is configured, so its
// fixed owner is deployment input and never a token request's choice.
func proveReferenceOAuthOrganizationAPIKeyExchange(t *testing.T, ctx context.Context, live liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, baseline reference.FeatureSet, workers reference.WorkerSet, workerConfigs []deliverypg.WorkerConfig, config reference.ReferenceConfig, client *http.Client, base, origin string, messages <-chan string, user identity.UserID, jwt ...bool) {
	t.Helper()
	recipient := registerReferenceOrganizationHuman(t, ctx, client, base, origin, baseline, workers, messages)
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres",
		"identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity",
		"rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "organization/postgres", "identity/apikey/postgres"}
	apply := applyRequest(t, ctx, stores, modules)
	apply.CommandID = "migration_org_oauth_key_selected_0001"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-org-oauth-key-selected"))
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("organization source migration", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("organization source initialization", err)
	}
	creator := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	second := referenceAPIKeyBearer(t, ctx, features, c, origin, recipient.user, "organization-recipient@example.invalid")
	orgs, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	idempotency := func(text string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	orgAuth := func(caller apikey.Authentication) organization.Authentication {
		return organization.Authentication{TenantID: caller.TenantID, Bearer: caller.Bearer}
	}
	created, err := orgs.Create(ctx, organization.CreateOperationRequest{Authentication: orgAuth(creator),
		IdempotencyKey: idempotency("reference-oauth-organization-create"), Name: "OAuth independent owner",
		Slug: "oauth-independent-owner", CorrelationID: "reference-oauth-organization-create"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine organization-owner creation", err)
	}
	orgID := created.OrganizationID
	added, err := orgs.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: orgAuth(creator),
		IdempotencyKey: idempotency("reference-oauth-organization-second-owner"), OrganizationID: orgID,
		UserID: recipient.user, Role: organization.RoleOwner, OrganizationVersion: 1,
		CorrelationID: "reference-oauth-organization-second-owner"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine second organization owner", err)
	}
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Host == "" {
		t.Fatal("fixture issuer authority unavailable")
	}
	serve := func(selected reference.FeatureSet) (*reference.Server, *httptest.Server) {
		t.Helper()
		server, err := reference.NewServer(config, deps, selected)
		if err != nil {
			t.Fatal("organization exchange HTTPS composition", err)
		}
		listener := httptest.NewTLSServer(server.Handler())
		t.Cleanup(listener.Close)
		return server, listener
	}
	call := func(listener *httptest.Server, path, contentType string, body []byte, bearer string, basic *referenceOAuthOrganizationAPIKeyExchangeFixture, key string, expected int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, listener.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = issuer.Host
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", contentType)
		if basic != nil {
			request.SetBasicAuth(url.QueryEscape(basic.client.ID), url.QueryEscape(basic.secret))
		} else {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		transport := listener.Client()
		transport.Timeout = 5 * time.Second
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("actual Reference organization exchange HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 131072 || response.StatusCode != expected {
			t.Fatal("organization exchange response", path, response.StatusCode)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("organization exchange lost TLS trust or response custody")
		}
		if bearer != "" && bytes.Contains(payload, []byte(bearer)) || basic != nil && bytes.Contains(payload, []byte(basic.secret)) {
			t.Fatal("organization exchange disclosed caller custody")
		}
		return payload
	}
	keyCall := func(listener *httptest.Server, action, key string, input any, caller apikey.Authentication) []byte {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return call(listener, "/v1/apikey/"+action, "application/json", body, caller.Bearer.Token(), nil, key, http.StatusOK)
	}
	_, sourceAPI := serve(features)
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	var issued struct {
		Committed bool   `json:"committed"`
		Secret    string `json:"secret"`
		Key       struct {
			ID      apikey.KeyID `json:"id"`
			Version uint64       `json:"version"`
		} `json:"key"`
	}
	payload := keyCall(sourceAPI, "create", "reference-oauth-organization-key-create", map[string]any{
		"organizationID": orgID, "name": "Independent OAuth source", "permissions": []string{"invoice.read", "invoice.write"}, "expiresAt": expires,
	}, creator)
	if json.Unmarshal(payload, &issued) != nil || !issued.Committed || issued.Secret == "" || issued.Key.ID == "" {
		t.Fatal("genuine organization source-key HTTPS creation")
	}
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	source, err := keys.Get(ctx, apikey.GetRequest{Authentication: second, OrganizationID: apikey.OrganizationID(orgID), KeyID: issued.Key.ID})
	if err != nil || source.Record.Owner.Spec().Kind != apikey.OwnerOrganization || source.Record.Owner.Spec().OrganizationID != apikey.OrganizationID(orgID) || source.Record.Owner.Spec().UserID != "" {
		t.Fatal("genuine source aliased its creator as owner", err)
	}
	fixture := configureReferenceOAuthOrganizationAPIKeyExchange(t, &c, deps, origin, apikey.OrganizationID(orgID))
	if len(jwt) == 1 && jwt[0] {
		authority, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		c.OAuthOrganizationAPIKeyExchange.Protocol.AccessFormat = oauth.AccessFormatJWT
		c.OAuthOrganizationAPIKeyExchange.Protocol.Discovery.JWKSURI = origin + "/.well-known/jwks.json"
		c.OAuthOrganizationAPIKeyExchange.AccessSigning = authority
		c.HTTPOAuthOrganizationAPIKeyExchange.EmergencyMaximumKeys = 64
		c.HTTPOAuthOrganizationAPIKeyExchange.Degraded = func(context.Context, identityhttp.SafeRateEvent) error { return nil }
		fixture.jwt = true
		proveReferenceExchangeJWTRefusals(t, c, deps, "reference_oauth_organization_api_key_exchange", func(s *reference.StoreConfiguration, row string) {
			issuer, transport := *s.OAuthOrganizationAPIKeyExchange, *s.HTTPOAuthOrganizationAPIKeyExchange
			switch row {
			case "no-http":
				s.HTTPOAuthOrganizationAPIKeyExchange = nil
			case "short-authority":
				issuer.AccessSigning = shortReferenceAuthority(t)
			case "no-authority":
				issuer.AccessSigning = nil
			case "no-degraded":
				transport.Degraded = nil
			case "opaque-with-rate":
				issuer.AccessSigning, issuer.Protocol.AccessFormat, issuer.Protocol.Discovery.JWKSURI = nil, oauth.AccessFormatOpaque, ""
			}
			s.OAuthOrganizationAPIKeyExchange = &issuer
			if s.HTTPOAuthOrganizationAPIKeyExchange != nil {
				s.HTTPOAuthOrganizationAPIKeyExchange = &transport
			}
		})
	}
	exchangeStores, exchangeFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	fixture.install(t, ctx, exchangeStores, live.pool)
	if err := exchangeFeatures.Initialize(ctx); err != nil {
		t.Fatal("native organization exchange initialization", err)
	}
	checked, err := exchangeStores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"oauth-server/postgres"}})
	wantVersion := uint64(12)
	if fixture.jwt {
		wantVersion = 100
	}
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != wantVersion || checked.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("selected organization history not ready", err)
	}
	exchangeServer, api := serve(exchangeFeatures)
	var verifyAccess func(*testing.T, string)
	if fixture.jwt {
		admin, err := exchangeFeatures.OAuthOrganizationAPIKeyExchangeAdministration()
		if err != nil {
			t.Fatal(err)
		}
		// An organization-owned token is userless: its subject is the
		// authenticated client, never a user.
		verifyAccess = activateReferenceExchangeJWT(t, ctx, admin, api.Client(), api.URL, issuer.Host, origin, fixture.client.ID, fixture.client.Resource,
			func(sub string) bool { return sub == "client:"+fixture.client.ID })
	}
	exchangeForm := func(subject, subjectType, scope string) []byte {
		return []byte(url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {subject},
			"subject_token_type": {subjectType}, "requested_token_type": {oauth.AccessTokenType},
			"resource": {fixture.client.Resource}, "scope": {scope}}.Encode())
	}
	type tokenReply struct {
		AccessToken     string `json:"access_token"`
		TokenType       string `json:"token_type"`
		IssuedTokenType string `json:"issued_token_type"`
		Scope           string `json:"scope"`
		ExpiresIn       int    `json:"expires_in"`
	}
	exchange := func(subject, subjectType, scope, key string) tokenReply {
		t.Helper()
		body := call(api, "/oauth2/token", "application/x-www-form-urlencoded", exchangeForm(subject, subjectType, scope), "", &fixture, key, http.StatusOK)
		var result tokenReply
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &result) != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 5 ||
			result.AccessToken == "" || result.AccessToken == subject || result.TokenType != "Bearer" ||
			result.IssuedTokenType != oauth.AccessTokenType || result.Scope != scope || result.ExpiresIn < 1 || result.ExpiresIn > 60 ||
			bytes.Contains(body, []byte(issued.Secret)) {
			t.Fatal("organization exchange lost bounded access-only custody")
		}
		if verifyAccess != nil {
			verifyAccess(t, result.AccessToken)
		}
		return result
	}
	const rootRequest = "reference-oauth-organization-root-original"
	const childRequest = "reference-oauth-organization-child-original"
	root := exchange(issued.Secret, oauth.APIKeyTokenType, "invoice.read invoice.write", rootRequest)
	rootPrincipal, err := exchangeFeatures.VerifyOAuthOrganizationAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: root.AccessToken, Scope: "invoice.read"})
	if err != nil || rootPrincipal.RequireScope("invoice.read") != nil || rootPrincipal.Owner() != source.Record.Owner ||
		rootPrincipal.APIKeyActor() != issued.Key.ID || rootPrincipal.Lineage().Depth != 1 || rootPrincipal.Lineage().ParentID != string(issued.Key.ID) ||
		rootPrincipal.Lineage().ParentTokenType != oauth.APIKeyTokenType {
		t.Fatal("actual organization resource lost the original key owner or lineage", err)
	}
	removed, err := orgs.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: orgAuth(second), OrganizationID: orgID,
		UserID: user, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "reference-oauth-organization-remove-creator"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine source creator removal", err)
	}
	child := exchange(root.AccessToken, oauth.AccessTokenType, "invoice.read", childRequest)
	if child.ExpiresIn > root.ExpiresIn {
		t.Fatal("narrower organization child outlived its parent")
	}
	for i, token := range []tokenReply{root, child} {
		principal, err := exchangeFeatures.VerifyOAuthOrganizationAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		lineage := principal.Lineage()
		if err != nil || principal.RequireScope("invoice.read") != nil || principal.Owner() != source.Record.Owner ||
			principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != issued.Key.ID || principal.TenantID() != otpTenant ||
			principal.ClientID() != fixture.client.ID || principal.ClientVersion() != fixture.client.Version || principal.Resource() != fixture.client.Resource ||
			lineage.RootID != source.Record.RootID || lineage.RootVersion != source.Record.RootVersion || lineage.Depth != uint8(i+1) {
			t.Fatal("creator removal changed actual organization resource authority", err)
		}
		if !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) {
			t.Fatal("organization resource exceeded its original evidence deadline")
		}
		if i == 1 && (lineage.ParentID != rootPrincipal.Lineage().TokenID || lineage.ParentTokenType != oauth.AccessTokenType || principal.RequireScope("invoice.write") == nil) {
			t.Fatal("organization child regained removed authority or lost its actual OAuth parent")
		}
	}
	for _, original := range []struct {
		subject, subjectType, scope, key string
	}{
		{issued.Secret, oauth.APIKeyTokenType, root.Scope, rootRequest},
		{root.AccessToken, oauth.AccessTokenType, child.Scope, childRequest},
	} {
		body := call(api, "/oauth2/token", "application/x-www-form-urlencoded", exchangeForm(original.subject, original.subjectType, original.scope), "", &fixture, original.key, http.StatusBadRequest)
		var denial map[string]string
		if json.Unmarshal(body, &denial) != nil || len(denial) != 1 || denial["error"] != "invalid_grant" {
			t.Fatal("exact organization exchange retry disclosed or replaced access custody")
		}
	}
	introspect := func(token tokenReply, active bool) {
		t.Helper()
		body := call(api, "/oauth2/introspect", "application/x-www-form-urlencoded",
			[]byte(url.Values{"token": {token.AccessToken}, "token_type_hint": {"access_token"}}.Encode()), "", &fixture, "", http.StatusOK)
		var result struct {
			Active   bool   `json:"active"`
			Subject  string `json:"sub"`
			ClientID string `json:"client_id"`
			Scope    string `json:"scope"`
			Audience string `json:"aud"`
			Issuer   string `json:"iss"`
		}
		if json.Unmarshal(body, &result) != nil || result.Active != active {
			t.Fatal("owning-client organization introspection state")
		}
		if active {
			if result.Subject != oauth.ClientSubject(fixture.client.ID) || result.ClientID != fixture.client.ID || result.Scope != token.Scope || result.Audience != fixture.client.Resource || result.Issuer != origin {
				t.Fatal("organization introspection fabricated a USER or changed the Basic caller/resource")
			}
		} else {
			var fields map[string]json.RawMessage
			if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || string(fields["active"]) != "false" {
				t.Fatal("inactive organization introspection retained metadata")
			}
		}
	}
	introspect(root, true)
	introspect(child, true)
	unchanged, err := keys.Get(ctx, apikey.GetRequest{Authentication: second, OrganizationID: apikey.OrganizationID(orgID), KeyID: issued.Key.ID})
	if err != nil || unchanged.Record.Owner != source.Record.Owner || unchanged.Record.Status != apikey.KeyActive ||
		unchanged.Record.Version != source.Record.Version || unchanged.Record.AuthorityVersion != source.Record.AuthorityVersion ||
		!slices.Equal(unchanged.Record.Grant, source.Record.Grant) {
		t.Fatal("OAuth delegation changed the independent organization source grant", err)
	}
	var revoked struct {
		Committed bool `json:"committed"`
	}
	if json.Unmarshal(keyCall(api, "delete", "reference-oauth-organization-key-revoke", map[string]any{
		"keyID": issued.Key.ID, "expectedVersion": source.Record.Version,
	}, second), &revoked) != nil || !revoked.Committed {
		t.Fatal("genuine organization source-key withdrawal")
	}
	for _, token := range []tokenReply{root, child} {
		introspect(token, false)
		principal, err := exchangeFeatures.VerifyOAuthOrganizationAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		if !errors.Is(err, oauth.ErrInvalidResourceToken) || principal != (oauth.OrganizationResourcePrincipal{}) || principal.RequireScope("invoice.read") == nil {
			t.Fatal("withdrawn organization key retained genuine descendant resource authority", err)
		}
	}
	current, err := keys.Get(ctx, apikey.GetRequest{Authentication: second, OrganizationID: apikey.OrganizationID(orgID), KeyID: issued.Key.ID})
	if err != nil || current.Record.Status != apikey.KeyRevoked || current.Record.Owner != source.Record.Owner ||
		len(current.Record.Grant) != 0 || current.Record.Version != source.Record.Version+1 {
		t.Fatal("organization source withdrawal lost its owner or revocation tombstone", err)
	}
	if ready := exchangeServer.Readiness(ctx); !ready.Ready {
		t.Fatal("current organization client registration is not ready", ready.Failures)
	}
	var provenance []byte
	if err := live.pool.Raw().QueryRow(ctx, `SELECT g.api_key_source FROM oauth_store.grants g JOIN oauth_store.artifacts a USING(grant_id) WHERE a.artifact_id=$1 AND g.client_id=$2 AND g.client_version=$3`, rootPrincipal.Lineage().TokenID, fixture.client.ID, fixture.client.Version).Scan(&provenance); err != nil {
		t.Fatal("read original organization client authority scope", err)
	}
	var originalClient struct {
		ClientNamespace, ClientAuthoritySubject string
		ClientAuthorityVersion                  uint64
	}
	if json.Unmarshal(provenance, &originalClient) != nil || originalClient.ClientNamespace != c.OAuthOrganizationAPIKeyExchange.ClientPolicyNamespace ||
		originalClient.ClientAuthoritySubject == "" || originalClient.ClientAuthorityVersion != 1 {
		t.Fatal("original organization grant lost its exact configured client authority")
	}
	// The native grant owns this derived client subject. Withdraw its existing
	// epoch through the same public authority operation as workload readiness,
	// without reconstructing the private derivation or replacing schema state.
	tx, err := live.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		bounded, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(bounded)
	}()
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(otpTenant), PolicyNamespace: originalClient.ClientNamespace,
		SubjectID: authorization.SubjectID(originalClient.ClientAuthoritySubject)}
	if _, err := authority.AdvanceAuthority(ctx, tx, scope, originalClient.ClientAuthorityVersion, time.Second); err != nil {
		t.Fatal("withdraw exact configured organization client epoch", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	checked, err = exchangeStores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"oauth-server/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != wantVersion || checked.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("client epoch withdrawal changed the installed organization history", err)
	}
	ready := exchangeServer.Readiness(ctx)
	if ready.Ready || !slices.Contains(ready.Failures, reference.ReadinessCode("native_unavailable")) {
		t.Fatal("withdrawn organization client epoch retained runtime readiness", ready.Failures)
	}
}
