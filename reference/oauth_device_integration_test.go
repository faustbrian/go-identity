//go:build integration

package reference_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/device"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	devicepg "github.com/faustbrian/go-oauth-server/postgres/device"
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

const referenceDeviceClient = "reference-device"
const referenceConfidentialDeviceClient = "reference-confidential-device"

// Only these registered clients and the authenticated user's own mutation are
// admitted. The native service still owns current client and human authority.
type referenceDevicePolicy struct{}

func (referenceDevicePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 {
		switch r.Action {
		case "identity.oauth-server.device-authorize", "identity.oauth-server.device-authorize.recover", "identity.oauth-server.device-token", "identity.oauth-server.device-token.recover":
			_, err := identity.ParseCommandID(string(r.Resource.ID))
			if r.Subject.Kind == authorization.SubjectServiceAccount && (r.Subject.ID == referenceDeviceClient || r.Subject.ID == referenceConfidentialDeviceClient) && r.Resource.Type == "identity.anonymous-flow" && err == nil {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		case "identity.oauth-server.device-approve", "identity.oauth-server.device-approve.recover", "identity.oauth-server.device-deny", "identity.oauth-server.device-deny.recover":
			if r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(r.Subject.ID) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func configureReferenceDevice(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	issuer, err := oauth.NewIssuer(origin)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := oauth.NewPlatformOwner("deployment")
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	var tokenMaterial, lookupMaterial, intent, requestMaterial [32]byte
	for _, key := range []*[32]byte{&tokenMaterial, &lookupMaterial, &intent, &requestMaterial} {
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatal("device fixture entropy unavailable")
		}
	}
	tokenKey, err := oauth.NewTokenDigestKey(1, tokenMaterial[:])
	clear(tokenMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	lookupKey, err := oauth.NewTokenDigestKey(1, lookupMaterial[:])
	clear(lookupMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	requestKeys, err := kernel.NewRequestKeyConfig("reference-device", requestMaterial, query)
	clear(requestMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	protectedOAuthPolicy := registrationRiskPolicy(t, 9, false)
	counters := c.PasswordSignup.Counters
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: protectedOAuthPolicy}
	counters.EnforceLockouts = true
	for _, operation := range []risk.Action{"identity.oauth-server.authorize", "identity.oauth-server.continue", "identity.oauth-server.token", "identity.oauth-server.revoke", "identity.oauth-server.consent-delete", "identity.oauth-server.consent-update", "identity.oauth-server.device-authorize", "identity.oauth-server.device-approve", "identity.oauth-server.device-deny", "identity.oauth-server.device-token"} {
		admitted, err := protectedOAuthPolicy.Admit(operation)
		if err != nil || admitted.Profile.Class != risk.Privileged || !slices.Equal(admitted.Profile.RequiredSignals, []string{"velocity"}) {
			t.Fatal("device graph lacks native protected velocity policy")
		}
	}
	protocol := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: "reference-device", Resource: "https://resource.example", Scopes: scopes,
		Clients:   []oauth.Client{{ID: referenceDeviceClient, Owner: owner, Version: 1, Public: true, AuthenticationMethod: "none", DeviceAuthorization: true, Redirects: []string{"https://client.example/callback"}, Scopes: scopes.Scopes(), Resource: "https://resource.example"}},
		Discovery: oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: origin + "/oauth2/authorize", TokenEndpoint: origin + "/oauth2/token", RevocationEndpoint: origin + "/oauth2/revoke"},
		Clock:     clock.System{}, MaximumDuration: c.OTP.Timeout, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour}
	policy := device.Config{Enabled: true, TenantID: otpTenant, VerificationURI: origin + "/v1/oauth-server/device-inspect", TokenEndpoint: origin + "/oauth2/token", AuthorizationEndpoint: origin + "/oauth2/device_authorization", TTL: time.Minute, PollInterval: 5 * time.Second, VerificationURICompleteBytes: 512, LookupLimit: 32}
	c.OAuthDevice = &reference.OAuthDeviceConfiguration{AccessSubjectKey: [32]byte{0x5a, 0x21}, Protocol: protocol, Schema: "oauth_store", TokenKeys: []oauth.TokenDigestKey{tokenKey}, ActiveTokenKeyVersion: 1, IntentKey: intent, ActiveEnvelopeKeyID: "issue-envelope", Coordinator: c.PasswordSignup.Native.Coordinator, RequestKeys: requestKeys, PolicyID: "reference-device", Counters: counters, Device: devicepg.Config{Policy: policy, LookupKeys: []oauth.TokenDigestKey{lookupKey}, ActiveLookupKeyVersion: 1}}
	c.HTTPOAuthDevice = &reference.HTTPOAuthDeviceConfiguration{Namespace: "reference-device-http"}
}

func TestReferencePostgresOAuthDeviceHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthDevice: true})
}

func TestReferencePostgresOAuthDeviceConfidentialHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthDevice: true, oauthDeviceConfidential: true})
}

func configureReferenceConfidentialDevice(t *testing.T, c *reference.StoreConfiguration) string {
	t.Helper()
	client := c.OAuthDevice.Protocol.Clients[0]
	client.ID = referenceConfidentialDeviceClient
	client.Public = false
	client.AuthenticationMethod = "client_secret_basic"
	token, err := oauth.NewToken()
	if err != nil {
		t.Fatal("confidential device fixture entropy unavailable")
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal("confidential device fixture secret unavailable")
	}
	secret, err := password.NewSecret([]byte(wire))
	if err != nil {
		t.Fatal("confidential device fixture secret rejected")
	}
	verifier, err := oauth.NewClientSecretVerifier(client.ID, client.Version, secret)
	secret.Destroy()
	if err != nil {
		t.Fatal("confidential device fixture verifier rejected")
	}
	c.OAuthDevice.Protocol.Clients = append(c.OAuthDevice.Protocol.Clients, client)
	c.OAuthDevice.Protocol.ClientSecrets = append(c.OAuthDevice.Protocol.ClientSecrets, verifier)
	return wire
}

func TestReferencePostgresOAuthDeviceResumesInstalledBase(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthDevice: true, oauthDeviceBaseInstalled: true})
}

func installReferenceDeviceBase(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	owned, err := backend.ForNamespace("identity_oauth_device")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(oauthpg.MigrationSource{Schema: "oauth_store", Version: 1}, owned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install original native OAuth migration", err)
	}
}

func assertReferenceDeviceSuffixPlan(t *testing.T, plan reference.MigrationPlan) {
	t.Helper()
	var versions []uint64
	for _, step := range plan.Steps {
		if step.Owner == "oauth-server/postgres" {
			versions = append(versions, step.ToVersion)
		}
	}
	if !slices.Equal(versions, []uint64{2, 3}) {
		t.Fatal("expected only the unapplied consent and device steps", versions)
	}
}

func proveReferenceCapabilityNativeSuffix(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	modules := []reference.ModuleID{"capability/postgres/identity"}
	assertCompatible := func(version uint64) {
		t.Helper()
		check, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
		if err != nil || len(check.Statuses) != 1 || check.Statuses[0].CurrentVersion != version ||
			check.Statuses[0].RequiredVersion != 7 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
			t.Fatal("selected capability prefix was not ready at the committed native version", version, err)
		}
		plan, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
		if err != nil || len(plan.Plan.Steps) != 0 {
			t.Fatal("Reference attempted to apply or remove the separate native capability index", err)
		}
	}
	assertCompatible(7)
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	owned, err := backend.ForNamespace("identity_capability")
	if err != nil {
		t.Fatal(err)
	}
	source, err := migrations.NewFSSource(fixtureMigrationFiles{capabilitypg.Migrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, owned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install immutable native-only index after acknowledged Reference command", err)
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, `SELECT indisvalid AND indisready FROM pg_index
WHERE indexrelid='public.capability_privacy_download_supersession_candidates'::regclass`).Scan(&ready); err != nil || !ready {
		t.Fatal("native-only migration did not install a valid, ready index", err)
	}
	assertCompatible(8)
}

func proveReferenceDeviceReadiness(t *testing.T, ctx context.Context, server *reference.Server, pool *database.Pool) {
	t.Helper()
	for _, object := range []struct{ name, hide, restore string }{
		{"device effects table", `ALTER TABLE oauth_store.device_effects RENAME TO fixture_missing_device_effects`, `ALTER TABLE oauth_store.fixture_missing_device_effects RENAME TO device_effects`},
		{"device root column", `ALTER TABLE oauth_store.artifacts RENAME COLUMN device_root_grant TO fixture_missing_device_root`, `ALTER TABLE oauth_store.artifacts RENAME COLUMN fixture_missing_device_root TO device_root_grant`},
		{"device lineage constraint", `ALTER TABLE oauth_store.artifacts RENAME CONSTRAINT artifacts_device_origin TO fixture_missing_device_origin`, `ALTER TABLE oauth_store.artifacts RENAME CONSTRAINT fixture_missing_device_origin TO artifacts_device_origin`},
	} {
		t.Run(object.name, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, object.hide); err != nil {
				t.Fatal("could not hide the selected native schema object", err)
			}
			missing := server.Readiness(ctx)
			if _, err := pool.Raw().Exec(ctx, object.restore); err != nil {
				t.Fatal("could not restore the selected native schema object", err)
			}
			if missing.Ready || !slices.Contains(missing.Failures, reference.ReadinessCode("schema_incompatible")) || !server.Readiness(ctx).Ready {
				t.Fatal("readiness ignored an unavailable device schema object", missing.Failures)
			}
		})
	}
}

func proveReferenceIssuerWithoutHTTP(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, config reference.ReferenceConfig, origin string, delivery []deliverypg.WorkerConfig,
	compose func(reference.StoreConfiguration, reference.ReferenceDependencies) (reference.StoreSet, error),
) {
	t.Helper()
	oidc := c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil
	c.HTTPOAuthDevice = nil
	c.HTTPOAuthConfidentialOIDC = nil
	c.HTTPOAuthPublicOIDC = nil
	stores, err := compose(c, d)
	if err != nil {
		t.Fatal("native issuer selection required HTTP", err)
	}
	defer func() {
		if err := stores.Close(ctx); err != nil {
			t.Error("close native-only Reference graph", err)
		}
	}()
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, delivery...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, d, features)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range server.OpenAPI().Operations() {
		if strings.HasPrefix(op.Record.OperationID, "identity.oauth-server.") {
			t.Fatal("native-only selection advertised an issuer operation", op.Record.OperationID)
		}
	}
	if c.OAuthDevice != nil {
		verificationURI := c.OAuthDevice.Device.Policy.VerificationURI
		for _, target := range []string{verificationURI, verificationURI + "?user_code=BCDF-GHJK"} {
			parsed, err := url.Parse(target)
			if err != nil {
				t.Fatal("parse the configured device verification URI", err)
			}
			out := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, parsed.RequestURI(), nil)
			req.Host = parsed.Host
			req.TLS, req.RemoteAddr = &tls.ConnectionState{}, "127.0.0.1:12345"
			server.Handler().ServeHTTP(out, req)
			if out.Code != http.StatusNotFound {
				t.Fatal("native-only selection exposed its configured device verification URI", out.Code)
			}
		}
	}
	if oidc {
		issuer, err := url.Parse(origin)
		if err != nil {
			t.Fatal("invalid fixture issuer origin")
		}
		for _, route := range []struct{ method, path string }{
			{http.MethodGet, "/oauth2/authorize"}, {http.MethodPost, "/oauth2/continue"},
			{http.MethodPost, "/oauth2/token"}, {http.MethodPost, "/oauth2/revoke"},
			{http.MethodGet, "/.well-known/openid-configuration"}, {http.MethodGet, "/.well-known/jwks.json"},
			{http.MethodGet, "/oauth2/userinfo"},
		} {
			out := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(ctx, route.method, route.path, nil)
			req.Host, req.TLS, req.RemoteAddr = issuer.Host, &tls.ConnectionState{}, "127.0.0.1:12345"
			server.Handler().ServeHTTP(out, req)
			if out.Code != http.StatusNotFound {
				t.Fatalf("native-only issuer exposed %s %s: %d", route.method, route.path, out.Code)
			}
		}
	}
}

// verifyAccess, when set, checks a JWT access token in place of the opaque
// access format; the refresh token stays opaque either way.
func proveReferenceDeviceHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, certificate *x509.Certificate, verifyAccess ...func(*testing.T, string)) {
	t.Helper()
	if len(cookies) != 1 || len(csrf) != 43 {
		t.Fatal("genuine signin omitted browser cookie or CSRF custody")
	}
	call := func(method, path, contentType, body, selectedOrigin, selectedCSRF string, selectedCookies []*http.Cookie, status int) map[string]json.RawMessage {
		t.Helper()
		target := base + path
		if strings.HasPrefix(path, origin+"/") {
			target = path
		}
		r, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if selectedOrigin != "" {
			r.Header.Set("Origin", selectedOrigin)
		}
		if selectedCSRF != "" {
			r.Header.Set("X-CSRF-Token", selectedCSRF)
		}
		for _, cookie := range selectedCookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("actual device HTTPS request failed")
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.StatusCode != status {
			t.Fatal("device HTTPS status or bounded body", method, strings.Split(path, "?")[0], response.StatusCode, "expected", status)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("device operation changed browser custody or cache policy")
		}
		if selectedOrigin != "" && selectedOrigin != origin && status == http.StatusForbidden {
			// Reference's outer CORS guard denies an unselected origin before
			// the device handler can render a protocol error.
			if string(wire) != "identity.http.origin_denied\n" {
				t.Fatal("unexpected Reference cross-origin denial envelope")
			}
			return nil
		}
		var out map[string]json.RawMessage
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("invalid device JSON response", method, strings.Split(path, "?")[0], status)
		}
		if status != http.StatusOK && (len(out) != 1 || out["error"] == nil) {
			t.Fatal("device denial disclosed credentials or private metadata")
		}
		return out
	}
	text := func(out map[string]json.RawMessage, key string) string {
		t.Helper()
		var value string
		if json.Unmarshal(out[key], &value) != nil || value == "" {
			t.Fatal("device response missing bounded text field", key)
		}
		return value
	}
	requireError := func(out map[string]json.RawMessage, want string) {
		t.Helper()
		if got := text(out, "error"); got != want {
			t.Fatal("unexpected device protocol error", got, "expected", want)
		}
	}
	type issuedDevice struct {
		code, user, verificationURI, verificationURIComplete string
		interval                                             time.Duration
	}
	readIssued := func(out map[string]json.RawMessage) issuedDevice {
		t.Helper()
		var interval, lifetime int
		code, user := text(out, "device_code"), text(out, "user_code")
		decoded, err := base64.RawURLEncoding.DecodeString(code)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != code || len(out) != 6 || len(user) != 9 || user[4] != '-' {
			t.Fatal("device issuance lost canonical code or closed response shape")
		}
		if text(out, "verification_uri") != origin+"/v1/oauth-server/device-inspect" || text(out, "verification_uri_complete") != origin+"/v1/oauth-server/device-inspect?"+(url.Values{"user_code": {user}}).Encode() || json.Unmarshal(out["interval"], &interval) != nil || interval != 5 || json.Unmarshal(out["expires_in"], &lifetime) != nil || lifetime < 1 || lifetime > 60 {
			t.Fatal("device issuance changed selected URI, lifetime or poll interval")
		}
		return issuedDevice{code: code, user: user, verificationURI: text(out, "verification_uri"), verificationURIComplete: text(out, "verification_uri_complete"), interval: time.Duration(interval) * time.Second}
	}
	issue := func() issuedDevice {
		t.Helper()
		form := url.Values{"client_id": {referenceDeviceClient}, "scope": {"identity:read"}, "resource": {"https://resource.example"}}
		return readIssued(call(http.MethodPost, "/oauth2/device_authorization", "application/x-www-form-urlencoded", form.Encode(), "", "", nil, 200))
	}
	poll := func(issued issuedDevice, status int) map[string]json.RawMessage {
		t.Helper()
		form := url.Values{"client_id": {referenceDeviceClient}, "grant_type": {device.GrantType}, "device_code": {issued.code}}
		return call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), "", "", nil, status)
	}
	mutate := func(action string, body map[string]string, selectedOrigin, selectedCSRF string, status int) map[string]json.RawMessage {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return call(http.MethodPost, "/v1/oauth-server/device-"+action, "application/json", string(wire), selectedOrigin, selectedCSRF, cookies, status)
	}
	toolkit := selectReferenceDeviceToolkit(t, base, origin, certificate)
	if toolkit != nil && len(verifyAccess) == 1 && verifyAccess[0] != nil {
		// The external public device consumer pins the opaque access format,
		// so the JWT access journey runs natively and says so.
		t.Log("JWT access: external public device consumer skipped; it pins the opaque access format")
		toolkit = nil
	}
	var approved issuedDevice
	if toolkit == nil {
		approved = issue()
	} else {
		approved = readIssued(toolkit.run(t, ctx, "issue", ""))
	}
	pending, denied := issue(), issue()
	// Both live polling cases become eligible in one real-clock wait, while
	// approval/denial and their rejected attempts run inside that interval.
	pollAt := time.Now().Add(pending.interval)
	requireError(call(http.MethodGet, approved.verificationURI, "", "", "", "", cookies, 400), "invalid_request")
	requireError(call(http.MethodGet, approved.verificationURIComplete, "", "", "", "", nil, 400), "invalid_request")
	call(http.MethodPost, approved.verificationURIComplete, "", "", origin, "", cookies, http.StatusMethodNotAllowed)
	requireError(call(http.MethodGet, approved.verificationURI, "application/x-www-form-urlencoded", "user_code="+approved.user, "", "", cookies, 400), "invalid_request")
	prompt := call(http.MethodGet, approved.verificationURIComplete, "", "", "", "", cookies, 200)
	enteredCodeURI := approved.verificationURI + "?" + (url.Values{"user_code": {strings.ToLower(approved.user)}}).Encode()
	enteredPrompt := call(http.MethodGet, enteredCodeURI, "", "", "", "", cookies, 200)
	if text(enteredPrompt, "canonical_user_code") != approved.user {
		t.Fatal("entering the code at the advertised verification URI lost canonicalization")
	}
	var scopes, resources []string
	var expiry time.Time
	if len(prompt) != 5 || text(prompt, "canonical_user_code") != approved.user || text(prompt, "client_display_name") != referenceDeviceClient || json.Unmarshal(prompt["scopes"], &scopes) != nil || !slices.Equal(scopes, []string{"identity:read"}) || json.Unmarshal(prompt["resources"], &resources) != nil || !slices.Equal(resources, []string{"https://resource.example"}) || json.Unmarshal(prompt["expires_at"], &expiry) != nil || !expiry.After(pollAt) {
		t.Fatal("authenticated device inspection lost bounded canonical display")
	}
	approval := map[string]string{"user_code": approved.user, "confirmed_user_code": approved.user}
	requireError(mutate("approve", map[string]string{"user_code": approved.user}, origin, csrf, 400), "invalid_request")
	requireError(mutate("approve", map[string]string{"user_code": approved.user, "confirmed_user_code": denied.user}, origin, csrf, 400), "access_denied")
	requireError(mutate("approve", approval, origin, "", 403), "origin_or_csrf_denied")
	wrongCSRF := "A" + csrf[1:]
	if wrongCSRF == csrf {
		wrongCSRF = "B" + csrf[1:]
	}
	requireError(mutate("approve", approval, origin, wrongCSRF, 400), "access_denied")
	mutate("approve", approval, "https://other.example", csrf, 403)
	verificationTimer := time.NewTimer(time.Until(pollAt))
	defer verificationTimer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("device verification exceeded its original poll interval")
	case <-verificationTimer.C:
	}
	requireError(poll(approved, 400), "authorization_pending")
	pollAt = time.Now().Add(approved.interval)
	if out := mutate("approve", approval, origin, csrf, 200); len(out) != 2 || text(out, "state") != "approved" {
		t.Fatal("explicit authenticated code match did not approve")
	}
	denial := map[string]string{"user_code": denied.user}
	for range 2 {
		if out := mutate("deny", denial, origin, csrf, 200); len(out) != 2 || text(out, "state") != "denied" {
			t.Fatal("genuine device denial was not idempotent")
		}
	}
	requireError(poll(denied, 400), "access_denied")
	timer := time.NewTimer(time.Until(pollAt))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("device journey expired before advertised poll interval")
	case <-timer.C:
	}
	requireError(poll(pending, 400), "authorization_pending")
	var tokens map[string]json.RawMessage
	if toolkit == nil {
		tokens = poll(approved, 200)
	} else {
		tokens = toolkit.run(t, ctx, "poll", approved.code)
	}
	var lifetime int
	if len(tokens) != 5 || text(tokens, "token_type") != "Bearer" || text(tokens, "scope") != "identity:read" || json.Unmarshal(tokens["expires_in"], &lifetime) != nil || lifetime < 1 || lifetime > 60 {
		t.Fatal("approved device did not issue bounded native tokens")
	}
	for _, name := range []string{"access_token", "refresh_token"} {
		secret := text(tokens, name)
		if name == "access_token" && len(verifyAccess) == 1 && verifyAccess[0] != nil {
			verifyAccess[0](t, secret)
			continue
		}
		decoded, err := base64.RawURLEncoding.DecodeString(secret)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != secret || secret == approved.code || secret == csrf {
			t.Fatal("device token custody or canonical format changed", name)
		}
	}
	requireError(poll(approved, 400), "access_denied")
	if toolkit != nil {
		t.Log("external public device consumer originated issuance and the first approved poll")
	}
}

func proveReferenceConfidentialDeviceHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, clientSecret string) {
	t.Helper()
	for _, profile := range []struct {
		name          string
		authorization url.Values
	}{
		{"explicit-scope-and-resource", url.Values{"scope": {"identity:read"}, "resource": {"https://resource.example"}}},
		{"configured-defaults-empty-form", url.Values{}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceConfidentialDeviceAuthorizationHTTP(t, ctx, client, base, origin, cookies, csrf, clientSecret, profile.authorization)
		})
	}
}

func proveReferenceConfidentialDeviceAuthorizationHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, clientSecret string, authorization url.Values) {
	t.Helper()
	proveReferenceConfidentialDeviceAuthorizationToolkitHTTP(t, ctx, client, base, origin, cookies, csrf, clientSecret, authorization, nil)
}

func proveReferenceConfidentialDeviceAuthorizationToolkitHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, clientSecret string, authorization url.Values, toolkit *referenceDeviceBasicToolkit) {
	t.Helper()
	if len(cookies) != 1 || len(csrf) != 43 || len(clientSecret) != 43 {
		t.Fatal("confidential device requires genuine browser and configured secret custody")
	}
	call := func(method, path, contentType, body, secret string, browserCookies []*http.Cookie, status int) map[string]json.RawMessage {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if secret != "" {
			r.SetBasicAuth(url.QueryEscape(referenceConfidentialDeviceClient), url.QueryEscape(secret))
		}
		if len(browserCookies) != 0 {
			if method == http.MethodPost {
				r.Header.Set("Origin", origin)
				r.Header.Set("X-CSRF-Token", csrf)
			}
			for _, cookie := range browserCookies {
				r.AddCookie(cookie)
			}
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("actual confidential device HTTPS request failed")
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.StatusCode != status {
			t.Fatal("confidential device HTTPS status or bounded body", method, strings.Split(path, "?")[0], response.StatusCode, "expected", status)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || strings.Contains(string(wire), clientSecret) {
			t.Fatal("confidential device changed browser custody, cache policy or secret redaction")
		}
		if status == http.StatusUnauthorized && response.Header.Get("WWW-Authenticate") != `Basic realm="oauth2"` {
			t.Fatal("confidential device authentication denial lost Basic challenge")
		}
		var out map[string]json.RawMessage
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("invalid confidential device JSON response")
		}
		if status != http.StatusOK && (len(out) != 1 || out["error"] == nil) {
			t.Fatal("confidential device denial disclosed a bearer or private metadata")
		}
		return out
	}
	text := func(out map[string]json.RawMessage, key string) string {
		t.Helper()
		var value string
		if json.Unmarshal(out[key], &value) != nil || value == "" {
			t.Fatal("confidential device response missing text field", key)
		}
		return value
	}
	requireError := func(out map[string]json.RawMessage, want string) {
		t.Helper()
		if text(out, "error") != want {
			t.Fatal("unexpected confidential device protocol error", "expected", want)
		}
	}
	wrongSecret := "A" + clientSecret[1:]
	if wrongSecret == clientSecret {
		wrongSecret = "B" + clientSecret[1:]
	}
	formType := "application/x-www-form-urlencoded"
	missingAuthorization := url.Values{"client_id": {referenceConfidentialDeviceClient}, "scope": {"identity:read"}, "resource": {"https://resource.example"}}
	requireError(call(http.MethodPost, "/oauth2/device_authorization", formType, missingAuthorization.Encode(), "", nil, 401), "invalid_client")
	requireError(call(http.MethodPost, "/oauth2/device_authorization", formType, authorization.Encode(), wrongSecret, nil, 401), "invalid_client")
	var issued map[string]json.RawMessage
	if toolkit == nil {
		issued = call(http.MethodPost, "/oauth2/device_authorization", formType, authorization.Encode(), clientSecret, nil, 200)
	} else {
		issued = toolkit.run(t, ctx, "issue", clientSecret, "")
	}
	deviceCode, userCode := text(issued, "device_code"), text(issued, "user_code")
	decoded, err := base64.RawURLEncoding.DecodeString(deviceCode)
	var interval, lifetime int
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != deviceCode || len(issued) != 6 || len(userCode) != 9 || userCode[4] != '-' {
		t.Fatal("confidential device issuance lost canonical codes or closed response shape")
	}
	if text(issued, "verification_uri") != origin+"/v1/oauth-server/device-inspect" || text(issued, "verification_uri_complete") != origin+"/v1/oauth-server/device-inspect?"+(url.Values{"user_code": {userCode}}).Encode() || json.Unmarshal(issued["interval"], &interval) != nil || interval != 5 || json.Unmarshal(issued["expires_in"], &lifetime) != nil || lifetime < 1 || lifetime > 60 {
		t.Fatal("confidential device issuance changed URI, lifetime or poll interval")
	}
	pollAt := time.Now().Add(time.Duration(interval) * time.Second)
	poll := url.Values{"grant_type": {device.GrantType}, "device_code": {deviceCode}}
	missingPoll := url.Values{"client_id": {referenceConfidentialDeviceClient}, "grant_type": {device.GrantType}, "device_code": {deviceCode}}
	requireError(call(http.MethodPost, "/oauth2/token", formType, missingPoll.Encode(), "", nil, 401), "invalid_client")
	requireError(call(http.MethodPost, "/oauth2/token", formType, poll.Encode(), wrongSecret, nil, 401), "invalid_client")
	if toolkit != nil {
		// Honor the original advertised interval before the external client's
		// first pending poll, then keep the same original code for approval.
		timer := time.NewTimer(time.Until(pollAt))
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("confidential device expired before original pending poll")
		case <-timer.C:
		}
		requireError(toolkit.run(t, ctx, "pending", clientSecret, deviceCode), "authorization_pending")
		pollAt = time.Now().Add(time.Duration(interval) * time.Second)
	}
	inspectPath := "/v1/oauth-server/device-inspect?" + (url.Values{"user_code": {strings.ToLower(userCode)}}).Encode()
	prompt := call(http.MethodGet, inspectPath, "", "", "", cookies, 200)
	var scopes, resources []string
	var expires time.Time
	if len(prompt) != 5 || text(prompt, "canonical_user_code") != userCode || text(prompt, "client_display_name") != referenceConfidentialDeviceClient || json.Unmarshal(prompt["scopes"], &scopes) != nil || !slices.Equal(scopes, []string{"identity:read"}) || json.Unmarshal(prompt["resources"], &resources) != nil || !slices.Equal(resources, []string{"https://resource.example"}) || json.Unmarshal(prompt["expires_at"], &expires) != nil || !expires.After(pollAt) {
		t.Fatal("genuine browser inspection lost confidential client or grant binding")
	}
	approval, err := json.Marshal(map[string]string{"user_code": userCode, "confirmed_user_code": userCode})
	if err != nil {
		t.Fatal(err)
	}
	approved := call(http.MethodPost, "/v1/oauth-server/device-approve", "application/json", string(approval), "", cookies, 200)
	if len(approved) != 2 || text(approved, "state") != "approved" {
		t.Fatal("genuine browser did not approve the confidential device")
	}
	timer := time.NewTimer(time.Until(pollAt))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("confidential device journey expired before advertised poll interval")
	case <-timer.C:
	}
	// Invalid credentials must still deny after approval, without consuming
	// the grant the correctly authenticated device is about to exchange.
	requireError(call(http.MethodPost, "/oauth2/token", formType, missingPoll.Encode(), "", nil, 401), "invalid_client")
	requireError(call(http.MethodPost, "/oauth2/token", formType, poll.Encode(), wrongSecret, nil, 401), "invalid_client")
	var tokens map[string]json.RawMessage
	if toolkit == nil {
		tokens = call(http.MethodPost, "/oauth2/token", formType, poll.Encode(), clientSecret, nil, 200)
	} else {
		tokens = toolkit.run(t, ctx, "poll", clientSecret, deviceCode)
	}
	if len(tokens) != 5 || text(tokens, "token_type") != "Bearer" || text(tokens, "scope") != "identity:read" || json.Unmarshal(tokens["expires_in"], &lifetime) != nil || lifetime < 1 || lifetime > 60 {
		t.Fatal("approved confidential device did not issue bounded native tokens")
	}
	accessToken, refreshToken := text(tokens, "access_token"), text(tokens, "refresh_token")
	for _, bearer := range []string{accessToken, refreshToken} {
		decoded, err := base64.RawURLEncoding.DecodeString(bearer)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != bearer || bearer == deviceCode || bearer == csrf || bearer == clientSecret {
			t.Fatal("confidential device token lost canonical or separate custody")
		}
	}
	if accessToken == refreshToken {
		t.Fatal("confidential device access and refresh custody were not distinct")
	}
	requireError(call(http.MethodPost, "/oauth2/token", formType, poll.Encode(), clientSecret, nil, 400), "access_denied")
	if toolkit != nil {
		t.Run("external-confidential-denial", func(t *testing.T) {
			denied := toolkit.run(t, ctx, "issue", clientSecret, "")
			deniedCode, deniedUser := text(denied, "device_code"), text(denied, "user_code")
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(deniedCode)
			defer clear(decoded)
			if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != deniedCode ||
				len(denied) != 6 || len(deniedUser) != 9 || deniedUser[4] != '-' || deniedCode == deviceCode || deniedUser == userCode {
				t.Fatal("external denial requires a distinct original native grant")
			}
			denial, err := json.Marshal(map[string]string{"user_code": deniedUser})
			if err != nil {
				t.Fatal("cannot construct genuine browser denial")
			}
			for range 2 {
				out := call(http.MethodPost, "/v1/oauth-server/device-deny", "application/json", string(denial), "", cookies, http.StatusOK)
				if len(out) != 2 || text(out, "state") != "denied" {
					t.Fatal("genuine browser denial did not remain idempotent")
				}
			}
			for range 2 {
				requireError(toolkit.run(t, ctx, "denied", clientSecret, deniedCode), "access_denied")
			}
		})
	}
}

// TestReferencePostgresOAuthDeviceTOTPHTTPS proves the device flow from a
// password/TOTP session: a browser awaiting its second factor can neither
// review nor approve; approval and the issuing poll succeed; a live
// recovery-code session cannot approve; a factor disabled between approval
// and the poll stops the poll from issuing tokens; and disable revokes the
// session, which can then no longer approve.
func TestReferencePostgresOAuthDeviceTOTPHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, oauthDevice: true, oauthDeviceTOTP: true}, true)
}

func proveReferenceDeviceTOTPHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, recoveryLogin func() ([]*http.Cookie, string), disable func(), live func([]*http.Cookie) bool) {
	t.Helper()
	if len(cookies) != 1 || len(csrf) != 43 {
		t.Fatal("password/TOTP sign-in omitted browser cookie or CSRF custody")
	}
	call := func(method, path, contentType, body string, browser []*http.Cookie, browserCSRF string) (int, map[string]json.RawMessage) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if browserCSRF != "" {
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", browserCSRF)
		}
		for _, cookie := range browser {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("actual device HTTPS request failed")
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("device operation changed browser custody, cache policy or body bound")
		}
		var out map[string]json.RawMessage
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("invalid device JSON response", method, path, response.StatusCode)
		}
		return response.StatusCode, out
	}
	type issuedDevice struct {
		code, user string
		interval   time.Duration
	}
	issue := func() issuedDevice {
		t.Helper()
		form := url.Values{"client_id": {referenceDeviceClient}, "scope": {"identity:read"}, "resource": {"https://resource.example"}}
		status, out := call(http.MethodPost, "/oauth2/device_authorization", "application/x-www-form-urlencoded", form.Encode(), nil, "")
		var code, user string
		var interval int
		if status != http.StatusOK || json.Unmarshal(out["device_code"], &code) != nil || json.Unmarshal(out["user_code"], &user) != nil || json.Unmarshal(out["interval"], &interval) != nil || code == "" || user == "" || interval < 1 {
			t.Fatal("device issuance failed", status)
		}
		return issuedDevice{code: code, user: user, interval: time.Duration(interval) * time.Second}
	}
	approve := func(d issuedDevice, browser []*http.Cookie, browserCSRF string) (int, string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"user_code": d.user, "confirmed_user_code": d.user})
		if err != nil {
			t.Fatal(err)
		}
		status, out := call(http.MethodPost, "/v1/oauth-server/device-approve", "application/json", string(body), browser, browserCSRF)
		var state, code string
		if status == http.StatusOK && (json.Unmarshal(out["state"], &state) != nil || state != "approved") {
			t.Fatal("device approval answered 200 without approving")
		}
		if status != http.StatusOK && (len(out) != 1 || json.Unmarshal(out["error"], &code) != nil) {
			t.Fatal("refused device approval disclosed private metadata", status)
		}
		return status, code
	}
	wait := func(d issuedDevice) {
		t.Helper()
		timer := time.NewTimer(d.interval + 200*time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			t.Fatal("device journey expired before its poll interval")
		case <-timer.C:
		}
	}
	poll := func(d issuedDevice) (int, string, map[string]json.RawMessage) {
		t.Helper()
		form := url.Values{"client_id": {referenceDeviceClient}, "grant_type": {device.GrantType}, "device_code": {d.code}}
		status, out := call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), nil, "")
		var code string
		if status != http.StatusOK && json.Unmarshal(out["error"], &code) != nil {
			t.Fatal("refused device poll lacks a protocol error", status)
		}
		return status, code, out
	}
	// A browser that passed the password but not its second factor holds no
	// session cookie, only its sign-in flow, so the device routes refuse it as
	// a request missing its required session cookie (400 invalid_request,
	// http/oauthserver device_consent.go), and its code stays pending.
	pending := issue()
	pendingCookies := referencePendingMFABrowser(t, ctx, client, base, origin)
	if status, out := call(http.MethodGet, "/v1/oauth-server/device-inspect?"+(url.Values{"user_code": {pending.user}}).Encode(), "", "", pendingCookies, ""); status != http.StatusBadRequest || string(out["error"]) != `"invalid_request"` || len(out) != 1 {
		t.Fatal("a browser awaiting its second factor was not refused device review as invalid_request", status)
	}
	if status, code := approve(pending, pendingCookies, csrf); status != http.StatusBadRequest || code != "invalid_request" {
		t.Fatal("a browser awaiting its second factor was not refused device approval as invalid_request", status, code)
	}
	// The password/TOTP session approves, and the approved grant's poll issues
	// tokens with the source factor fenced.
	approved := issue()
	if status, code := approve(approved, cookies, csrf); status != http.StatusOK {
		t.Fatal("password/TOTP session could not approve a device code", status, code)
	}
	wait(approved)
	if status, code, tokens := poll(approved); status != http.StatusOK || tokens["access_token"] == nil || tokens["refresh_token"] == nil {
		t.Fatal("approved password/TOTP device grant did not issue tokens", status, code)
	}
	if status, code, _ := poll(pending); status != http.StatusBadRequest || code != "authorization_pending" {
		t.Fatal("the pending-MFA browser's code left the pending state", status, code)
	}
	// A live recovery-code session never meets the issuer's factor policy.
	refused := issue()
	recoveryCookies, recoveryCSRF := recoveryLogin()
	if !live(recoveryCookies) {
		t.Fatal("recovery-code session is not live, so its refusal would prove nothing")
	}
	if status, code := approve(refused, recoveryCookies, recoveryCSRF); status != http.StatusBadRequest || code != "access_denied" {
		t.Fatal("live recovery-code session was not refused device approval as access_denied", status, code)
	}
	// A factor disabled between approval and the poll: the issuing poll fences
	// the source factor and answers access_denied. Without that fence the same
	// poll issues tokens (the discriminating run with it removed).
	fenced := issue()
	if status, code := approve(fenced, cookies, csrf); status != http.StatusOK {
		t.Fatal("password/TOTP session could not approve the second device code", status, code)
	}
	disable()
	wait(fenced)
	if status, code, out := poll(fenced); status != http.StatusBadRequest || code != "access_denied" || out["access_token"] != nil {
		t.Fatal("device poll issued tokens or answered otherwise after the source factor was disabled", status, code)
	}
	// Disable also revokes the session itself, so a later approval from it is
	// refused before the approval's factor fence: this proves revocation, not
	// that fence, which is proven below Reference.
	if live(cookies) {
		t.Fatal("disable left the disabling session live; the refusal below would then prove the factor fence")
	}
	late := issue()
	if status, code := approve(late, cookies, csrf); status != http.StatusBadRequest || code != "access_denied" {
		t.Fatal("the revoked session was not refused device approval as access_denied", status, code)
	}
	wait(late)
	if status, code, _ := poll(late); status != http.StatusBadRequest || code != "authorization_pending" {
		t.Fatal("an unapproved device code left the pending state", status, code)
	}
}

// referencePendingMFABrowser signs the graph's TOTP-enrolled user in with
// their password only and returns the browser's cookies, which hold the
// sign-in flow and no session: the sign-in stops at the MFA challenge.
func referencePendingMFABrowser(t *testing.T, ctx context.Context, client *http.Client, base, origin string) []*http.Cookie {
	t.Helper()
	post := func(path string, body any, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(string(wire)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("pending-MFA sign-in transport unavailable")
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if err != nil {
			t.Fatal(err)
		}
		return response, data
	}
	response, data := post("/v1/session/preauth-issue", map[string]string{"method": "password"}, nil)
	var flow struct {
		Issued bool   `json:"issued"`
		FlowID string `json:"flowID"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
		t.Fatal("pending-MFA preauthentication unavailable", response.StatusCode)
	}
	cookies := response.Cookies()
	response, data = post("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, cookies)
	var challenge struct {
		ChallengeRequired bool `json:"challengeRequired"`
		SignedIn          bool `json:"signedIn"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &challenge) != nil || !challenge.ChallengeRequired || challenge.SignedIn || len(response.Cookies()) != 0 || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("password sign-in of a TOTP user did not stop at the MFA challenge", response.StatusCode)
	}
	return cookies
}
