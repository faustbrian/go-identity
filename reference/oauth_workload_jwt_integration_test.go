//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

// The Reference workload issuer with JWT access issues ES256 at+jwt tokens
// bound to its one signing authority, serves that authority's keys on its
// only JWKS route, and refuses a JWT selection without the authority or the
// JWKS rate owner. Opaque access stays the default of this fixture.
func TestReferencePostgresOAuthWorkloadJWTAccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	f := newLiveStoresProfile(t, ctx, false, true)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	c, deps, policies, secret := referenceWorkloadConfiguration(t, f.config, origin)
	deps.PostgreSQL = f.pool
	authority, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthWorkload.Protocol.AccessFormat = oauth.AccessFormatJWT
	c.OAuthWorkload.Protocol.Discovery.JWKSURI = origin + "/.well-known/jwks.json"
	degraded := func(context.Context, identityhttp.SafeRateEvent) error { return nil }

	noAuthority := c
	workload := *c.OAuthWorkload
	noAuthority.OAuthWorkload = &workload
	if _, err := reference.ComposeStores(noAuthority, deps); err == nil {
		t.Fatal("JWT workload composed without its signing authority")
	}
	c.OAuthWorkload.AccessSigning = authority
	if _, err := reference.ComposeStores(c, deps); err == nil {
		t.Fatal("JWT workload composed without the JWKS rate owner")
	}
	opaqueWithAuthority := c
	opaqueWorkload := *c.OAuthWorkload
	opaqueWorkload.Protocol.AccessFormat, opaqueWorkload.Protocol.Discovery.JWKSURI = oauth.AccessFormatOpaque, ""
	opaqueWithAuthority.OAuthWorkload = &opaqueWorkload
	if _, err := reference.ComposeStores(opaqueWithAuthority, deps); err == nil {
		t.Fatal("opaque workload composed with an access signing authority")
	}
	c.HTTPOAuthWorkload.EmergencyMaximumKeys, c.HTTPOAuthWorkload.Degraded = 32, degraded

	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("JWT workload stores", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(referenceWorkloadServerConfig(policies), deps, features)
	if err != nil {
		t.Fatal("JWT workload server", err)
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "oauth-server/postgres"}
	if out, err := stores.ReferenceMigrationApply(ctx, applyRequest(t, ctx, stores, modules)); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("JWT workload migrations", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := f.pool.Raw().Exec(bounded, "DROP OWNED BY audit_writer,audit_reader,audit_retention; DROP ROLE audit_writer,audit_reader,audit_retention"); err != nil {
			t.Error("owned workload audit role cleanup", err)
		}
	})
	if err := stores.BootstrapOAuthWorkloads(ctx); err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("JWT workload initialization", err)
	}
	var serving atomic.Pointer[reference.Server]
	serving.Store(server)
	network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serving.Load().Handler().ServeHTTP(w, r) })
	network.StartTLS()
	client := network.Client()
	client.Timeout = 6 * time.Second
	get := func(path string) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 16385))
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatal("GET", path, res.StatusCode, string(body))
		}
		return body
	}
	post := func(action string, form url.Values) map[string]json.RawMessage {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/"+action, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(url.QueryEscape("reference-machine"), url.QueryEscape(secret))
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]json.RawMessage
		if json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&out) != nil || res.StatusCode != http.StatusOK {
			t.Fatal("workload", action, res.StatusCode)
		}
		return out
	}

	admin, err := features.OAuthWorkloadAdministration()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallAccessSigningKey(ctx, "workload-access", key); err != nil {
		t.Fatal("install access signing key", err)
	}
	var jwks oauth.JWKS
	if json.Unmarshal(get("/.well-known/jwks.json"), &jwks) != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Kid != "workload-access" || jwks.Keys[0].Alg != "ES256" || jwks.Keys[0].Crv != "P-256" {
		t.Fatal("JWKS does not serve the installed ES256 key", jwks)
	}
	if err := admin.ActivateAccessSigningKey(ctx, "workload-access"); err != nil {
		t.Fatal("activate access signing key", err)
	}
	issued := post("token", url.Values{"grant_type": {"client_credentials"}, "scope": {"workload:read"}, "resource": {"https://resource.example"}})
	var access string
	if json.Unmarshal(issued["access_token"], &access) != nil || strings.Count(access, ".") != 2 {
		t.Fatal("workload access token is not a compact JWT")
	}
	parts := strings.Split(access, ".")
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if string(header) != `{"alg":"ES256","typ":"at+jwt","kid":"workload-access"}` || json.Unmarshal(payload, &claims) != nil ||
		claims["sub"] != oauth.ClientSubject("reference-machine") || claims["client_id"] != "reference-machine" || claims["iss"] != origin {
		t.Fatal("workload JWT header or claims", string(header), claims)
	}
	if active := post("introspect", url.Values{"token": {access}}); string(active["active"]) != "true" {
		t.Fatal("workload JWT inactive at introspection")
	}
}
