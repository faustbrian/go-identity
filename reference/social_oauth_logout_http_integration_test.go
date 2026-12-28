//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

// Only the external issuer is controlled. Sign-in, logout start, the
// provider round trip and completion all enter the configured public server.
func TestReferencePostgresConfiguredOIDCLogoutHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSignin: true, socialOIDCLogout: true}, true)
}

// configureReferenceSocialLogout gives the controlled provider an end-session
// endpoint that returns to the selected completion route, then selects
// native and HTTP logout with one allowlisted final page.
func configureReferenceSocialLogout(t *testing.T, c *reference.StoreConfiguration, p *referenceSocialOIDCIssuer) {
	t.Helper()
	origin := c.SocialOAuth.Origin
	config := p.providerConfig(false)
	config.EndSessionEndpoint = p.server.URL + "/logout"
	config.PostLogoutRedirectURIs = []string{origin + "/v1/oauth/logout-complete"}
	provider, err := oauth.NewOIDCProvider(config)
	if err != nil {
		t.Fatal("configure provider logout", err)
	}
	t.Cleanup(provider.Close)
	c.SocialOAuth.Providers = []oauth.Provider{provider}
	c.SocialOAuth.Logout = &reference.SocialOAuthLogoutConfiguration{CallbackURI: origin + "/v1/oauth/logout-complete", FinalRedirectAllowlist: []string{origin + "/signed-out"}}
	c.HTTPSocialOAuth.Logout = true
}

// referenceSocialBrowserSignin signs a fresh browser in through the public
// OAuth routes and returns it with its synchronizer token.
func referenceSocialBrowserSignin(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, key string) (*http.Client, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	preauth := referenceLogoutPost(t, ctx, &client, endpoint+"/v1/session/preauth-issue", origin, `{"method":"oauth","remember":false}`, nil)
	var flow struct {
		FlowID string `json:"flowID"`
	}
	if preauth.StatusCode != 200 || json.NewDecoder(preauth.Body).Decode(&flow) != nil || flow.FlowID == "" {
		t.Fatal("public OAuth browser issuance failed", preauth.StatusCode)
	}
	preauth.Body.Close()
	body, _ := json.Marshal(map[string]any{"flowID": flow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false})
	start := referenceLogoutPost(t, ctx, &client, endpoint+"/v1/oauth/signin-start", origin, string(body), map[string]string{"Idempotency-Key": key})
	var started struct{ RedirectURI string }
	if start.StatusCode != 200 || json.NewDecoder(start.Body).Decode(&started) != nil || started.RedirectURI == "" {
		t.Fatal("public OAuth initiation failed", start.StatusCode)
	}
	start.Body.Close()
	authorization := referenceLogoutGet(t, &client, started.RedirectURI)
	authorization.Body.Close()
	callback := referenceLogoutGet(t, &client, authorization.Header.Get("Location"))
	// An unread body keeps its connection active, which no idle-connection
	// close can release.
	defer callback.Body.Close()
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != origin+"/social/complete" {
		t.Fatal("OAuth sign-in did not complete", callback.StatusCode)
	}
	for _, cookie := range callback.Cookies() {
		if cookie.Name == "__Host-identity_csrf" {
			return &client, cookie.Value
		}
	}
	t.Fatal("OAuth sign-in delivered no synchronizer")
	return nil, ""
}

func referenceLogoutPost(t *testing.T, ctx context.Context, client *http.Client, target, origin, body string, headers map[string]string) *http.Response {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	out, err := client.Do(r)
	if err != nil {
		t.Fatal("public request", err)
	}
	return out
}

func referenceLogoutGet(t *testing.T, client *http.Client, target string) *http.Response {
	t.Helper()
	out, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func referenceLogoutJSON(t *testing.T, out *http.Response) map[string]string {
	t.Helper()
	defer out.Body.Close()
	raw, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]string
	if json.Unmarshal(raw, &body) != nil {
		t.Fatal("logout response is not a flat JSON object", out.StatusCode, string(raw))
	}
	return body
}

func referenceLogoutAuthenticated(t *testing.T, client *http.Client, endpoint string) bool {
	t.Helper()
	out := referenceLogoutGet(t, client, endpoint+"/v1/session/get")
	defer out.Body.Close()
	var state struct {
		Authenticated bool `json:"authenticated"`
	}
	if out.StatusCode != 200 || json.NewDecoder(out.Body).Decode(&state) != nil {
		t.Fatal("session read failed", out.StatusCode)
	}
	return state.Authenticated
}

func proveReferenceSocialLogoutHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, ready func() bool) {
	t.Helper()
	// A fresh install with social logout selected must report ready; a lost
	// readiness entry for its purpose expansion fails here, not in production.
	if !ready() {
		t.Fatal("fresh social logout selection is not ready")
	}
	final := origin + "/signed-out"
	start := func(client *http.Client, csrf, key, body string) *http.Response {
		return referenceLogoutPost(t, ctx, client, endpoint+"/v1/oauth/logout-start", origin, body, map[string]string{"X-CSRF-Token": csrf, "Idempotency-Key": key})
	}
	client, csrf := referenceSocialBrowserSignin(t, ctx, base, endpoint, origin, provider, "reference-logout-signin")
	// An unregistered final page is refused before the session is touched.
	refused := start(client, csrf, "reference-logout-bad", `{"provider":"reference-oidc","finalRedirect":"https://evil.example/signed-out"}`)
	refused.Body.Close()
	if refused.StatusCode != http.StatusBadRequest || len(refused.Cookies()) != 0 || !referenceLogoutAuthenticated(t, client, endpoint) {
		t.Fatal("unregistered final page reached the owner", refused.StatusCode)
	}
	body := `{"provider":"reference-oidc","finalRedirect":"` + final + `"}`
	// The start clears the browser's cookie; a retry after a lost response
	// presents the original cookie again.
	target, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	original := client.Jar.Cookies(target)
	started := start(client, csrf, "reference-logout", body)
	deleted := len(started.Cookies()) == 1 && started.Cookies()[0].MaxAge < 0
	out := referenceLogoutJSON(t, started)
	if started.StatusCode != 200 || out["outcome"] != "provider_redirect" || !strings.HasPrefix(out["redirect"], provider.server.URL+"/logout?") || !deleted {
		t.Fatal("logout start", started.StatusCode, out["outcome"])
	}
	if referenceLogoutAuthenticated(t, client, endpoint) {
		t.Fatal("session survived logout start")
	}
	// The revoked cookie can only replay its original keyed request.
	retry := *client
	retry.Jar = nil
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/oauth/logout-start", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Idempotency-Key", "reference-logout")
	for _, cookie := range original {
		r.AddCookie(cookie)
	}
	resent, err := retry.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	replayed := referenceLogoutJSON(t, resent)
	if replayed["redirect"] != out["redirect"] {
		t.Fatal("keyed logout replay changed the provider redirect")
	}
	navigation := referenceLogoutGet(t, client, out["redirect"])
	navigation.Body.Close()
	callback := navigation.Header.Get("Location")
	if navigation.StatusCode != http.StatusSeeOther || !strings.HasPrefix(callback, origin+"/v1/oauth/logout-complete?state=") || provider.logouts.Load() != 1 {
		t.Fatal("provider did not return to the completion route", navigation.StatusCode)
	}
	completed := referenceLogoutGet(t, client, callback)
	completed.Body.Close()
	if completed.StatusCode != http.StatusSeeOther || completed.Header.Get("Location") != final {
		t.Fatal("completion did not redirect to the allowlisted final page", completed.StatusCode, completed.Header.Get("Location"))
	}
	again := referenceLogoutGet(t, client, callback)
	again.Body.Close()
	if again.StatusCode != http.StatusForbidden || again.Header.Get("Location") != "" {
		t.Fatal("completion replay", again.StatusCode)
	}
	// Two completions of one state with different provider results: the
	// later one is exactly a 409 conflict with no redirect.
	conflict := referenceLogoutGet(t, client, callback+"&error=server_error")
	if conflict.StatusCode != http.StatusConflict || conflict.Header.Get("Location") != "" {
		t.Fatal("different provider result for a consumed state", conflict.StatusCode)
	}
	if body := referenceLogoutJSON(t, conflict); len(body) != 1 || body["error"] != "conflict" {
		t.Fatal("conflict body", body)
	}
	// A provider error completes logout without a redirect or provider text.
	second, secondCSRF := referenceSocialBrowserSignin(t, ctx, base, endpoint, origin, provider, "reference-logout-signin-error")
	provider.logoutError.Store(true)
	errored := referenceLogoutJSON(t, start(second, secondCSRF, "reference-logout-error", body))
	navigation = referenceLogoutGet(t, second, errored["redirect"])
	navigation.Body.Close()
	parsed, err := url.Parse(navigation.Header.Get("Location"))
	if err != nil || parsed.Query().Get("error") != "server_error" {
		t.Fatal("provider did not return an error", err)
	}
	failed := referenceLogoutGet(t, second, navigation.Header.Get("Location"))
	if failed.StatusCode != http.StatusOK || failed.Header.Get("Location") != "" {
		t.Fatal("provider error completion", failed.StatusCode)
	}
	if body := referenceLogoutJSON(t, failed); len(body) != 1 || body["outcome"] != "provider_error" {
		t.Fatal("provider error body", body)
	}
	if referenceLogoutAuthenticated(t, second, endpoint) {
		t.Fatal("session survived a provider-error logout")
	}
	provider.logoutError.Store(false)

	// No caller endpoint is accepted: a provider logout endpoint in the body is
	// a closed-body refusal that revokes nothing.
	third, thirdCSRF := referenceSocialBrowserSignin(t, ctx, base, endpoint, origin, provider, "reference-logout-signin-complete")
	foreign := start(third, thirdCSRF, "reference-logout-caller-endpoint", `{"provider":"reference-oidc","endSessionEndpoint":"https://foreign.example/logout"}`)
	foreign.Body.Close()
	if foreign.StatusCode != http.StatusBadRequest || len(foreign.Cookies()) != 0 {
		t.Fatal("a caller-supplied provider endpoint reached logout start", foreign.StatusCode)
	}
	if !referenceLogoutAuthenticated(t, third, endpoint) {
		t.Fatal("a refused logout start revoked the session")
	}
	// Without a final page, a completed provider logout answers provider_complete
	// with no redirect.
	plain := referenceLogoutJSON(t, start(third, thirdCSRF, "reference-logout-complete", `{"provider":"reference-oidc"}`))
	navigation = referenceLogoutGet(t, third, plain["redirect"])
	navigation.Body.Close()
	done := referenceLogoutGet(t, third, navigation.Header.Get("Location"))
	if done.StatusCode != http.StatusOK || done.Header.Get("Location") != "" {
		t.Fatal("provider complete completion", done.StatusCode)
	}
	if body := referenceLogoutJSON(t, done); len(body) != 1 || body["outcome"] != "provider_complete" {
		t.Fatal("provider complete body", body)
	}
	if referenceLogoutAuthenticated(t, third, endpoint) {
		t.Fatal("session survived a completed provider logout")
	}
}

// Fresh install: enterprise OIDC logout and social logout expand one
// session_revocations CHECK in one session schema.
func TestReferencePostgresEnterpriseOIDCLogoutWithSocialLogout(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true, enterpriseOIDCLogout: true,
		socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSignin: true, socialOIDCLogout: true,
	})
}

// Existing enterprise deployment: social logout is selected later and its
// expansion follows the installed enterprise logout constraint.
func TestReferencePostgresEnterpriseOIDCLogoutThenSocialLogout(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true, enterpriseOIDCLogout: true, socialOIDCLogoutLater: true,
	})
}

// proveReferenceLogoutPurposes requires the one installed purpose CHECK to
// admit both enterprise and social logout revocations.
func proveReferenceLogoutPurposes(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, schema string) {
	t.Helper()
	rows, err := deps.PostgreSQL.Raw().Query(ctx, `SELECT pg_catalog.pg_get_constraintdef(c.oid) FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_class r ON r.oid=c.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace
 WHERE n.nspname=$1 AND r.relname='session_revocations' AND c.contype='c' AND c.conname LIKE 'session_revocations_purpose%'`, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var definitions []string
	for rows.Next() {
		var definition string
		if err := rows.Scan(&definition); err != nil {
			t.Fatal(err)
		}
		definitions = append(definitions, definition)
	}
	if rows.Err() != nil || len(definitions) != 1 || !strings.Contains(definitions[0], "identity.sso.oidc-logout") || !strings.Contains(definitions[0], "identity.oauth.logout-start") {
		t.Fatal("session revocation purposes do not admit both logouts", len(definitions))
	}
}

func proveReferenceEnterpriseAllowsLaterSocialLogout(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, selected enterpriseProvisioned, workers []deliverypg.WorkerConfig, modules []reference.ModuleID, origin string) {
	t.Helper()
	issuer := configureReferenceSocialOIDC(t, &c, origin, true, false)
	configureReferenceSocialSigninHTTP(t, &c)
	configureReferenceSocialLogout(t, &c, issuer)
	owners := append(append([]reference.ModuleID(nil), modules...), "identity/oauth/postgres")
	server, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workers, func(stores reference.StoreSet) {
		plan, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: owners})
		if err != nil {
			t.Fatal("enterprise logout history cannot accept later social logout", err)
		}
		var sessionSteps int
		for _, step := range plan.Plan.Steps {
			switch step.Owner {
			case "identity/oauth/postgres":
			case "identity/session/postgres":
				sessionSteps++
			default:
				t.Fatal("social logout opt-in attempted to change an installed prerequisite", step.Owner)
			}
		}
		if sessionSteps == 0 {
			t.Fatal("missing pending social logout session expansion")
		}
		result, err := stores.ReferenceMigrationApply(ctx, reference.ReferenceMigrationApplyRequest{CommandID: "migration_command_0002", Plan: plan.Plan,
			IdempotencyKey: enterpriseKey(t, "enterprise-later-social-logout-migration")})
		if err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("social logout enablement did not preserve enterprise history", err, result.Result.State())
		}
	})
	routes := 0
	for _, operation := range server.OpenAPI().Operations() {
		switch operation.Record.OperationID {
		case "identity.oauth.logout-start", "identity.oauth.logout-complete", "identity.sso.oidc-logout":
			routes++
		}
	}
	if routes != 3 {
		t.Fatal("later social logout did not keep both logout surfaces", routes)
	}
	proveReferenceLogoutPurposes(t, ctx, deps, c.Session.Native.Execution.Repository.Schema)
}

// Existing social logout deployment: enterprise OIDC logout is selected
// later. The social history keeps its checksum and nothing re-plans it.
func TestReferencePostgresSocialLogoutThenEnterpriseOIDCLogout(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true, enterpriseOIDCLogoutLater: true,
		socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSignin: true, socialOIDCLogout: true,
	})
}

func proveReferenceSocialLogoutThenEnterpriseLogout(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, selected enterpriseProvisioned, workers []deliverypg.WorkerConfig, modules []reference.ModuleID, origin string, issuer *referenceEnterpriseIssuer) {
	t.Helper()
	configureReferenceEnterpriseOIDCLogout(t, &c, issuer, origin)
	server, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workers, func(stores reference.StoreSet) {
		plan, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
		if err != nil {
			t.Fatal("social logout history cannot accept later enterprise logout", err)
		}
		if len(plan.Plan.Steps) == 0 {
			t.Fatal("missing pending enterprise logout migrations")
		}
		for _, step := range plan.Plan.Steps {
			if strings.Contains(step.ID, "oauth_logout") || step.Owner == "identity/oauth/postgres" {
				t.Fatal("enterprise logout opt-in re-planned social logout history", step.ID)
			}
		}
		result, err := stores.ReferenceMigrationApply(ctx, reference.ReferenceMigrationApplyRequest{CommandID: "migration_command_0002", Plan: plan.Plan,
			IdempotencyKey: enterpriseKey(t, "social-logout-later-enterprise-logout-migration")})
		if err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("enterprise logout enablement did not preserve social logout history", err, result.Result.State())
		}
	})
	if readiness := server.Readiness(ctx); !readiness.Ready {
		t.Fatal("social logout with later enterprise logout is not ready", readiness.Failures)
	}
	routes := 0
	for _, operation := range server.OpenAPI().Operations() {
		switch operation.Record.OperationID {
		case "identity.oauth.logout-start", "identity.oauth.logout-complete", "identity.sso.oidc-logout":
			routes++
		}
	}
	if routes != 3 {
		t.Fatal("later enterprise logout did not keep both logout surfaces", routes)
	}
	proveReferenceLogoutPurposes(t, ctx, deps, c.Session.Native.Execution.Repository.Schema)
}
