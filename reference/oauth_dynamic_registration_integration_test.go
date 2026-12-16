//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresOAuthDynamicRegistrationHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name                   string
		selected, confidential bool
	}{
		{name: "unselected"},
		{name: "public", selected: true},
		{name: "explicit_confidential", selected: true, confidential: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			w := &referenceDynamicRegistrationWitness{selected: profile.selected, confidential: profile.confidential}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, oauthPublicOIDC: true, oauthDynamicRegistration: w,
			})
			if !w.completed {
				t.Fatal("dynamic registration witness never reached the actual Reference HTTPS boundary")
			}
		})
	}
}

type referenceDynamicRegistrationWitness struct {
	selected, confidential, completed bool
	initial                           string
}

// This policy grants only the fixture platform's protocol admission. The real
// native store still authenticates, scopes and consumes initial-token custody.
type referenceDynamicRegistrationPolicy struct {
	authorization.Service
	platform string
}

func (p referenceDynamicRegistrationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.oauth-server.dynamic-register" && r.Action != "identity.oauth-server.dynamic-register.recover" {
		return p.Service.Decide(ctx, c)
	}
	allowed := r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectServiceAccount && string(r.Subject.ID) == p.platform &&
		(r.Resource.Type == "identity.anonymous-flow" && r.Resource.ID != "" ||
			r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.oauth-server.dynamic-register")
	outcome := authorization.Deny
	if allowed {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func referenceRegistrationInitialToken(t *testing.T) string {
	t.Helper()
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal("create original initial-access custody")
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal("reveal original initial-access custody once")
	}
	return wire
}

func (w *referenceDynamicRegistrationWitness) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OAuthPublicOIDC == nil || c.HTTPOAuthPublicOIDC == nil {
		t.Fatal("registration requires the existing public-aware HTTPS issuer fixture")
	}
	w.initial = referenceRegistrationInitialToken(t)
	if !w.selected {
		return
	}
	p := c.OAuthPublicOIDC
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read", "identity:write"})
	if err != nil {
		t.Fatal("construct distinct canonical and registration ceilings")
	}
	p.Protocol.Scopes, p.Protocol.ManagedClients.Scopes = scopes, scopes
	p.Protocol.ManagedClients.DynamicRegistration = &oauth.DynamicRegistrationPolicy{
		Audience: p.Protocol.Issuer.String() + "/oauth2/register", Version: 1,
		AllowedScopes: []string{"identity:read"}, ConfidentialClients: w.confidential,
	}
}

func (w *referenceDynamicRegistrationWitness) compose(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
	selection := reference.OAuthDynamicRegistrationConfiguration{Enabled: w.selected}
	if w.selected {
		selection.InitialAccessToken = w.initial
	}
	return reference.ComposeStoresWithOAuthDynamicRegistration(c, d, selection)
}

func (w *referenceDynamicRegistrationWitness) provisionAndCheckAdmission(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, features reference.FeatureSet, workers []deliverypg.WorkerConfig) {
	t.Helper()
	admin, adminErr := features.OAuthDynamicRegistrationAdministration()
	if !w.selected {
		var unavailable identity.UnavailableError
		if admin != nil || !errors.As(adminErr, &unavailable) {
			t.Fatal("unselected public issuer granted registration provisioning")
		}
		return
	}
	if adminErr != nil || admin == nil {
		t.Fatal("selected registration administration unavailable")
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected startup accepted missing native initial-access custody")
	}
	if err := admin.BootstrapInitialAccessToken(ctx, time.Time{}); !errors.Is(err, oauth.ErrInvalidRequest) {
		t.Fatal("registration administration did not preserve native expiry validation")
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("invalid explicit provisioning admitted selected startup")
	}
	native := referenceClientMutationNativeObserver(t, c, d)
	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Microsecond)
	other := referenceRegistrationInitialToken(t)
	if err := native.BootstrapRegistrationToken(ctx, other, expires); err != nil {
		t.Fatal("provision separate native digest through its actual owner")
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("startup substituted unrelated provisioned digest for configured custody")
	}
	if err := admin.BootstrapInitialAccessToken(ctx, expires); err != nil {
		t.Fatal("provision exact configured initial-access digest through selected administration")
	}
	if err := native.CheckDynamicRegistrationReadiness(ctx, w.initial); err != nil {
		t.Fatal("selected administration did not provision the existing native owner")
	}
	if err := admin.BootstrapInitialAccessToken(ctx, expires); err != nil {
		t.Fatal("identical explicit provisioning did not retain native replay semantics")
	}
	if err := admin.BootstrapInitialAccessToken(ctx, expires.Add(time.Minute)); !errors.Is(err, oauth.ErrAccessDenied) {
		t.Fatal("changed expiry replenished original initial-access custody")
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("exact native initial-access provisioning did not admit selected startup")
	}
	w.proveDisabledAfterRegistrationMigration(t, ctx, c, d, workers)
	for _, mismatch := range []string{"token", "owner", "version", "allowed_scopes"} {
		t.Run("startup_rejects_"+mismatch, func(t *testing.T) {
			invalid := c
			issuer := *c.OAuthPublicOIDC
			managed := *issuer.Protocol.ManagedClients
			profile := *managed.DynamicRegistration
			managed.DynamicRegistration, issuer.Protocol.ManagedClients = &profile, &managed
			invalid.OAuthPublicOIDC = &issuer
			selection := reference.OAuthDynamicRegistrationConfiguration{Enabled: true, InitialAccessToken: w.initial}
			switch mismatch {
			case "token":
				selection.InitialAccessToken = referenceRegistrationInitialToken(t)
			case "owner":
				owner, err := oauth.NewPlatformOwner("different-reference-owner")
				if err != nil {
					t.Fatal("construct distinct native owner")
				}
				managed.Owner = owner
			case "version":
				profile.Version++
			case "allowed_scopes":
				profile.AllowedScopes = []string{"identity:read", "identity:write"}
			}
			stores, err := reference.ComposeStoresWithOAuthDynamicRegistration(invalid, d, selection)
			if err != nil {
				return
			}
			defer stores.Close(ctx)
			providers, err := reference.ComposeProviders(stores)
			if err != nil {
				t.Fatal("mismatched graph failed before native admission")
			}
			workerSet, err := reference.ComposeWorkers(stores, providers, workers...)
			if err != nil {
				t.Fatal("mismatched graph lost unrelated workers")
			}
			selected, err := reference.ComposeFeatures(stores, providers, workerSet)
			if err != nil {
				t.Fatal("mismatched graph lost unrelated features")
			}
			if err := selected.Initialize(ctx); err == nil {
				t.Fatal("selected startup accepted mismatched native initial-access custody")
			}
		})
	}
}

func (w *referenceDynamicRegistrationWitness) proveDisabledAfterRegistrationMigration(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) {
	t.Helper()
	issuer := *c.OAuthPublicOIDC
	managed := *issuer.Protocol.ManagedClients
	managed.DynamicRegistration = nil
	issuer.Protocol.ManagedClients = &managed
	c.OAuthPublicOIDC = &issuer
	stores, err := reference.ComposeStoresWithOAuthDynamicRegistration(c, d, reference.OAuthDynamicRegistrationConfiguration{})
	if err != nil {
		t.Fatal("disabled registration rejected the retained public issuer")
	}
	defer stores.Close(ctx)
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal("disabled registration lost unrelated providers")
	}
	workerSet, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal("disabled registration lost unrelated workers")
	}
	base, err := reference.ComposeFeatures(stores, providers, workerSet)
	if err != nil {
		t.Fatal("disabled registration lost unrelated features")
	}
	if err := base.Initialize(ctx); err != nil {
		t.Fatal("the public issuer would not initialize with registration disabled after its migration")
	}
	var retained int
	if err := d.PostgreSQL.Raw().QueryRow(ctx, "SELECT count(*) FROM oauth_store.initial_registration_tokens WHERE consumed_command IS NULL").Scan(&retained); err != nil || retained != 2 {
		t.Fatal("disabling a route changed existing initial-access custody")
	}
}

func (w *referenceDynamicRegistrationWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, client *http.Client, origin string) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var registrationCertificate []byte
	request := func(method, path, token string, input map[string]any, status int) map[string]json.RawMessage {
		t.Helper()
		var body []byte
		if input != nil {
			var err error
			body, err = json.Marshal(input)
			if err != nil {
				t.Fatal("encode bounded RFC7591 metadata")
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct Reference HTTPS registration request")
		}
		if input != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("Reference registration HTTPS transport failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("registration HTTP status %d; want %d with bounded complete output", response.StatusCode, status)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("registration request did not use independently verified HTTPS")
		}
		if registrationCertificate == nil && len(response.TLS.PeerCertificates) != 0 {
			registrationCertificate = bytes.Clone(response.TLS.PeerCertificates[0].Raw)
		}
		headers, err := json.Marshal(response.Header)
		if err != nil || bytes.Contains(wire, []byte(w.initial)) || bytes.Contains(headers, []byte(w.initial)) {
			t.Fatal("registration exposed original initial-access custody")
		}
		if path == "/oauth2/register" && w.selected {
			if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("Location") != "" {
				t.Fatal("registration violated credential-free no-store response custody")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("registration response was not a bounded JSON object")
		}
		return fields
	}
	metadata := request(http.MethodGet, "/.well-known/openid-configuration", "", nil, http.StatusOK)
	for key := range metadata {
		if strings.Contains(key, "registration") && (key != "registration_endpoint" || !w.selected) {
			t.Fatal("issuer advertised an unselected registration management value")
		}
	}
	// RFC 8414 permits registration_endpoint to be omitted. This profile
	// requires the actual selected route and publishes it in OpenAPI.
	if _, advertised := metadata["registration_endpoint"]; w.selected && advertised {
		var endpoint string
		if json.Unmarshal(metadata["registration_endpoint"], &endpoint) != nil || endpoint != origin+"/oauth2/register" {
			t.Fatal("selected discovery advertised an incorrect registration endpoint")
		}
	}
	method := "none"
	if w.confidential {
		method = "client_secret_basic"
	}
	input := map[string]any{
		"public": !w.confidential, "redirect_uris": []string{referenceOIDCRedirect},
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": method, "scope": "identity:read", "client_name": "Reference native registration",
	}
	if !w.selected {
		request(http.MethodPost, "/oauth2/register", w.initial, input, http.StatusNotFound)
		w.completed = true
		return
	}
	assertCounts := func(clients, consumed int) {
		t.Helper()
		var actualClients, actualConsumed int
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM oauth_store.managed_clients), (SELECT count(*) FROM oauth_store.initial_registration_tokens WHERE consumed_command IS NOT NULL)`).Scan(&actualClients, &actualConsumed); err != nil || actualClients != clients || actualConsumed != consumed {
			t.Fatal("registration did not preserve atomic single-client creation and one-time initial-token consumption")
		}
	}
	assertCounts(0, 0)
	request(http.MethodPost, "/oauth2/register", "", input, http.StatusUnauthorized)
	request(http.MethodPost, "/oauth2/register", referenceRegistrationInitialToken(t), input, http.StatusUnauthorized)
	assertCounts(0, 0)
	for _, scope := range []string{"identity:write", "openid", "unknown:scope", "identity:read identity:read"} {
		invalid := make(map[string]any, len(input))
		for key, value := range input {
			invalid[key] = value
		}
		invalid["scope"] = scope
		request(http.MethodPost, "/oauth2/register", w.initial, invalid, http.StatusBadRequest)
		assertCounts(0, 0)
	}
	var created map[string]json.RawMessage
	if !w.confidential {
		created = runExternalOAuthDynamicRegistration(t, ctx, origin, registrationCertificate, w.initial)
	}
	if created == nil {
		created = request(http.MethodPost, "/oauth2/register", w.initial, input, http.StatusCreated)
	}
	var id string
	if json.Unmarshal(created["client_id"], &id) != nil || !strings.HasPrefix(id, oauth.ManagedClientPrefix) {
		t.Fatal("native registration did not return its actual managed-client identity")
	}
	for key, want := range input {
		var actual any
		encoded, err := json.Marshal(want)
		var normalized any
		if err != nil || json.Unmarshal(encoded, &normalized) != nil || json.Unmarshal(created[key], &actual) != nil || !reflect.DeepEqual(actual, normalized) {
			t.Fatal("registration did not preserve exact accepted RFC7591 metadata")
		}
	}
	wantFields := len(input) + 1
	var secret string
	if w.confidential {
		wantFields += 2
		var expires int
		if json.Unmarshal(created["client_secret"], &secret) != nil || secret == "" || json.Unmarshal(created["client_secret_expires_at"], &expires) != nil || expires != 0 {
			t.Fatal("explicit confidential registration omitted its sole fresh secret reveal")
		}
	}
	if len(created) != wantFields {
		t.Fatal("RFC7591 returned unselected fields, secret custody or RFC7592 management metadata")
	}
	assertCounts(1, 1)
	var digest []byte
	var owner, audience, storedID string
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT digest,platform_owner,audience,client_id FROM oauth_store.initial_registration_tokens WHERE client_id=$1 AND consumed_command IS NOT NULL`, id).Scan(&digest, &owner, &audience, &storedID); err != nil {
		t.Fatal("read actual native committed initial-token custody")
	}
	wantDigest := sha256.Sum256([]byte(w.initial))
	managed := c.OAuthPublicOIDC.Protocol.ManagedClients
	if !bytes.Equal(digest, wantDigest[:]) || owner != managed.Owner.PlatformID() || audience != managed.DynamicRegistration.Audience || storedID != id {
		t.Fatal("native registration lost exact digest, immutable owner or audience binding")
	}
	if w.confidential {
		var retained []byte
		expected, err := oauth.DigestClientSecret(id, 1, secret)
		if err != nil || d.PostgreSQL.Raw().QueryRow(ctx, `SELECT secret_digest FROM oauth_store.managed_clients WHERE client_id=$1`, id).Scan(&retained) != nil || !bytes.Equal(retained, expected[:]) {
			t.Fatal("confidential registration did not persist its bound digest-only secret")
		}
	}
	repeat := request(http.MethodPost, "/oauth2/register", w.initial, input, http.StatusUnauthorized)
	if len(repeat) != 1 || string(repeat["error"]) != `"invalid_token"` {
		t.Fatal("consumed initial token was resurrected or disclosed a repeat secret")
	}
	assertCounts(1, 1)
	for _, verb := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		request(verb, "/oauth2/register/"+id, w.initial, nil, http.StatusNotFound)
	}
	w.completed = true
}
