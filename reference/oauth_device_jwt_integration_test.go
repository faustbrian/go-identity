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
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresOAuthDeviceJWTHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthDevice: true, oauthDeviceJWT: true})
}

// configureReferenceDeviceJWT selects RFC 9068 JWT access for the device
// issuer: an ES256 authority covering the access lifetime, the canonical
// jwks_uri, and the rate.safe owner of the JWKS route.
func configureReferenceDeviceJWT(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	authority, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthDevice.Protocol.AccessFormat = oauth.AccessFormatJWT
	c.OAuthDevice.Protocol.Discovery.JWKSURI = origin + "/.well-known/jwks.json"
	c.OAuthDevice.AccessSigning = authority
	c.HTTPOAuthDevice.EmergencyMaximumKeys = 64
	c.HTTPOAuthDevice.Degraded = func(context.Context, identityhttp.SafeRateEvent) error { return nil }
}

// proveReferenceDeviceJWTRefusals proves JWT access composes only with its
// JWKS route and an authority that can sign for the whole access lifetime.
func proveReferenceDeviceJWTRefusals(t *testing.T, c reference.StoreConfiguration, d reference.ReferenceDependencies, compose func(reference.StoreConfiguration, reference.ReferenceDependencies) (reference.StoreSet, error)) {
	t.Helper()
	withoutHTTP := c
	withoutHTTP.HTTPOAuthDevice = nil
	if _, err := compose(withoutHTTP, d); err == nil {
		t.Fatal("JWT access device issuer composed without the HTTP profile")
	}
	short, err := oauth.NewSigningAuthority(clock.System{}, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	shortConfig := c
	shortIssuer := *c.OAuthDevice
	shortIssuer.AccessSigning = short
	shortConfig.OAuthDevice = &shortIssuer
	if _, err := compose(shortConfig, d); err == nil {
		t.Fatal("JWT access device issuer composed with an authority shorter than AccessTTL")
	}
	unsigned := c
	unsignedIssuer := *c.OAuthDevice
	unsignedIssuer.AccessSigning = nil
	unsigned.OAuthDevice = &unsignedIssuer
	if _, err := compose(unsigned, d); err == nil {
		t.Fatal("JWT access device issuer composed without a signing authority")
	}
	// No other JWT access issuer can share the device signing schema: the
	// graph refuses the workload and both OIDC issuers beside the device
	// issuer outright, before any signing lifecycle is composed.
	for name, share := range map[string]struct {
		field  string
		choose func(*reference.StoreConfiguration)
	}{
		"workload": {"reference_oauth_device", func(s *reference.StoreConfiguration) {
			s.OAuthWorkload = &reference.OAuthWorkloadConfiguration{Schema: c.OAuthDevice.Schema}
		}},
		"confidential-oidc": {"reference_oauth_confidential_oidc", func(s *reference.StoreConfiguration) {
			s.OAuthConfidentialOIDC = &reference.OAuthConfidentialOIDCConfiguration{Schema: c.OAuthDevice.Schema}
		}},
		"public-oidc": {"reference_oauth_public_oidc", func(s *reference.StoreConfiguration) {
			s.OAuthPublicOIDC = &reference.OAuthPublicOIDCConfiguration{Schema: c.OAuthDevice.Schema}
		}},
	} {
		shared := c
		share.choose(&shared)
		_, err := compose(shared, d)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != share.field {
			t.Fatal("a second JWT access issuer composed beside the device issuer", name, err)
		}
	}
	unrated := c
	unratedHTTP := *c.HTTPOAuthDevice
	unratedHTTP.Degraded = nil
	unrated.HTTPOAuthDevice = &unratedHTTP
	if _, err := compose(unrated, d); err == nil {
		t.Fatal("JWT access device issuer composed without the JWKS rate owner")
	}
}

// activateReferenceDeviceJWT installs, publishes and activates the device
// issuer's signing key, proves readiness waits for it and the JWKS route
// serves it, and returns the access-token check for the device grant.
func activateReferenceDeviceJWT(t *testing.T, ctx context.Context, server *reference.Server, features reference.FeatureSet, client *http.Client, origin string) func(*testing.T, string) {
	t.Helper()
	if r := server.Readiness(ctx); r.Ready {
		t.Fatal("JWT access device issuer ready before its signing key is held")
	}
	admin, err := features.OAuthDeviceAdministration()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallAccessSigningKey(ctx, "device-access", key); err != nil {
		t.Fatal("install access signing key", err)
	}
	if published, err := admin.PublishAccessSigningKeys(ctx); err != nil || len(published) != 1 || published[0].Kid != "device-access" {
		t.Fatal("publish access signing keys", err, published)
	}
	// The issuer's routes are served on its tenant host, reached by origin.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/.well-known/jwks.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	_ = response.Body.Close()
	var jwks oauth.JWKS
	if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(body, &jwks) != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Kid != "device-access" ||
		jwks.Keys[0].Alg != "ES256" || jwks.Keys[0].Crv != "P-256" ||
		jwks.Keys[0].X != base64.RawURLEncoding.EncodeToString(key.PublicKey.X.FillBytes(make([]byte, 32))) ||
		jwks.Keys[0].Y != base64.RawURLEncoding.EncodeToString(key.PublicKey.Y.FillBytes(make([]byte, 32))) {
		t.Fatal("device JWKS does not serve the installed ES256 public key", response.StatusCode, jwks)
	}
	if err := admin.ActivateAccessSigningKey(ctx, "device-access"); err != nil {
		t.Fatal("activate access signing key", err)
	}
	if r := server.Readiness(ctx); !r.Ready {
		t.Fatal("JWT access device issuer not ready with its selected key held", r.Failures)
	}
	x, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].X)
	y, _ := base64.RawURLEncoding.DecodeString(jwks.Keys[0].Y)
	served := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	return func(t *testing.T, access string) {
		t.Helper()
		parts := strings.Split(access, ".")
		if len(parts) != 3 {
			t.Fatal("device access token is not a compact JWT")
		}
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if string(header) != `{"alg":"ES256","typ":"at+jwt","kid":"device-access"}` || json.Unmarshal(payload, &claims) != nil {
			t.Fatal("device JWT header or payload", string(header))
		}
		sub, _ := claims["sub"].(string)
		// The keyed subject is opaque: never a raw internal user ID.
		if len(sub) != 43 || claims["client_id"] != referenceDeviceClient || claims["iss"] != origin || !jwtAudience(claims["aud"], "https://resource.example") || claims["scope"] != "identity:read" {
			t.Fatal("device JWT claims", claims)
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if len(signature) != 64 || !ecdsa.Verify(&served, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			t.Fatal("device JWT signature does not verify with the served JWKS key")
		}
	}
}

// jwtAudience reports whether aud is exactly the one resource, which RFC 9068
// access tokens carry as a single-element array.
func jwtAudience(aud any, resource string) bool {
	list, ok := aud.([]any)
	return ok && len(list) == 1 && list[0] == resource
}
