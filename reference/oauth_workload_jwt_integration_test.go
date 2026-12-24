//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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
	short, err := oauth.NewSigningAuthority(clock.System{}, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	shortConfig := c
	shortWorkload := *c.OAuthWorkload
	shortWorkload.AccessSigning = short
	shortConfig.OAuthWorkload = &shortWorkload
	if _, err := reference.ComposeStores(shortConfig, deps); err == nil {
		t.Fatal("JWT workload composed with an authority shorter than AccessTTL")
	}
	noHTTP := c
	noHTTP.HTTPOAuthWorkload = nil
	if _, err := reference.ComposeStores(noHTTP, deps); err == nil {
		t.Fatal("JWT workload composed without the HTTP profile serving its JWKS")
	}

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
	custody := func(s *reference.Server) bool {
		ready := s.Readiness(ctx)
		return !ready.Ready && slices.Contains(ready.Failures, reference.ReadinessCode("access_signing_custody"))
	}
	if !custody(server) {
		t.Fatal("JWT issuer ready before any signing key is selected", server.Readiness(ctx))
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
	published, err := admin.PublishAccessSigningKeys(ctx)
	if err != nil || len(published) != 1 || published[0].Kid != "workload-access" {
		t.Fatal("publish access signing keys", err, published)
	}
	var jwks oauth.JWKS
	if json.Unmarshal(get("/.well-known/jwks.json"), &jwks) != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Kid != "workload-access" || jwks.Keys[0].Alg != "ES256" || jwks.Keys[0].Crv != "P-256" ||
		jwks.Keys[0].X != base64.RawURLEncoding.EncodeToString(key.PublicKey.X.FillBytes(make([]byte, 32))) || jwks.Keys[0].Y != base64.RawURLEncoding.EncodeToString(key.PublicKey.Y.FillBytes(make([]byte, 32))) {
		t.Fatal("JWKS does not serve the installed ES256 public key", jwks)
	}
	if err := admin.ActivateAccessSigningKey(ctx, "workload-access"); err != nil {
		t.Fatal("activate access signing key", err)
	}
	if !server.Readiness(ctx).Ready {
		t.Fatal("JWT issuer not ready with its selected key held", server.Readiness(ctx))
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
		claims["sub"] != "oauth-worker" || claims["client_id"] != "reference-machine" || claims["iss"] != origin {
		t.Fatal("workload JWT header or claims", string(header), claims)
	}
	if active := post("introspect", url.Values{"token": {access}}); string(active["active"]) != "true" {
		t.Fatal("workload JWT inactive at introspection")
	}
	// The JWT's ES256 signature verifies with the public key the JWKS serves.
	x, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].X)
	y, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].Y)
	served := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(signature) != 64 || !ecdsa.Verify(&served, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("workload JWT signature does not verify with the served JWKS key")
	}
	// Private custody is per process: a restarted composition over the same
	// database, with a fresh authority, must not report ready until the key is
	// installed and activated again.
	restartedAuthority, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	restartedConfig := c
	restartedWorkload := *c.OAuthWorkload
	restartedWorkload.AccessSigning = restartedAuthority
	restartedConfig.OAuthWorkload = &restartedWorkload
	restarted, err := reference.ComposeStores(restartedConfig, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := restarted.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	rp, err := reference.ComposeProviders(restarted)
	if err != nil {
		t.Fatal(err)
	}
	rw, err := reference.ComposeWorkers(restarted, rp)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := reference.ComposeFeatures(restarted, rp, rw)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := reference.NewServer(referenceWorkloadServerConfig(policies), deps, rf)
	if err != nil {
		t.Fatal(err)
	}
	if err := rf.Initialize(ctx); err != nil {
		t.Fatal("restarted JWT workload initialization", err)
	}
	if !custody(rs) {
		t.Fatal("restarted JWT issuer without custody reported ready", rs.Readiness(ctx))
	}
	restartedAdmin, err := rf.OAuthWorkloadAdministration()
	if err != nil {
		t.Fatal(err)
	}
	if err := restartedAdmin.InstallAccessSigningKey(ctx, "workload-access", key); err != nil {
		t.Fatal("re-install after restart", err)
	}
	if _, err := restartedAdmin.PublishAccessSigningKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restartedAdmin.ActivateAccessSigningKey(ctx, "workload-access"); err != nil || !rs.Readiness(ctx).Ready {
		t.Fatal("re-installed custody not ready", err, rs.Readiness(ctx))
	}
	// A durable selection naming another kid than this process signs with is
	// not ready: the restarted process rotates to a new key, so the original
	// process, still active on the old key, must report custody failure.
	next, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := restartedAdmin.InstallAccessSigningKey(ctx, "workload-next", next); err != nil {
		t.Fatal(err)
	}
	if _, err := restartedAdmin.PublishAccessSigningKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restartedAdmin.ActivateAccessSigningKey(ctx, "workload-next"); err != nil || !rs.Readiness(ctx).Ready {
		t.Fatal("rotated custody not ready", err)
	}
	if !custody(server) {
		t.Fatal("process active on a key other than the durable selection reported ready", server.Readiness(ctx))
	}
	// A durably compromised selected key fails closed even with local custody.
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE oauth_store.signing_keys SET state='compromised' WHERE kid='workload-next'"); err != nil {
		t.Fatal("durable compromise", err)
	}
	if !custody(rs) {
		t.Fatal("durably compromised selected key reported ready", rs.Readiness(ctx))
	}
}
