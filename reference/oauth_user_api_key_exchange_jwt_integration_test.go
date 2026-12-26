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
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

// activateReferenceUserKeyJWT installs, publishes and activates the USER
// API-key exchange issuer's signing key, proves the JWKS route serves it, and
// returns the access-token check for the exchange.
func activateReferenceUserKeyJWT(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base, host, origin, clientID, resource string) func(*testing.T, string) {
	t.Helper()
	admin, err := features.OAuthUserAPIKeyExchangeAdministration()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallAccessSigningKey(ctx, "user-key-access", key); err != nil {
		t.Fatal("install access signing key", err)
	}
	if published, err := admin.PublishAccessSigningKeys(ctx); err != nil || len(published) != 1 || published[0].Kid != "user-key-access" {
		t.Fatal("publish access signing keys", err, published)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/.well-known/jwks.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = host
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	_ = response.Body.Close()
	var jwks oauth.JWKS
	if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(body, &jwks) != nil || len(jwks.Keys) != 1 || jwks.Keys[0].Kid != "user-key-access" ||
		jwks.Keys[0].Alg != "ES256" || jwks.Keys[0].Crv != "P-256" ||
		jwks.Keys[0].X != base64.RawURLEncoding.EncodeToString(key.PublicKey.X.FillBytes(make([]byte, 32))) ||
		jwks.Keys[0].Y != base64.RawURLEncoding.EncodeToString(key.PublicKey.Y.FillBytes(make([]byte, 32))) {
		t.Fatal("USER-key exchange JWKS does not serve the installed ES256 public key", response.StatusCode, jwks)
	}
	if err := admin.ActivateAccessSigningKey(ctx, "user-key-access"); err != nil {
		t.Fatal("activate access signing key", err)
	}
	served := key.PublicKey
	return func(t *testing.T, access string) {
		t.Helper()
		parts := strings.Split(access, ".")
		if len(parts) != 3 {
			t.Fatal("USER-key exchange access token is not a compact JWT")
		}
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if string(header) != `{"alg":"ES256","typ":"at+jwt","kid":"user-key-access"}` || json.Unmarshal(payload, &claims) != nil {
			t.Fatal("USER-key exchange JWT header or payload", string(header))
		}
		sub, _ := claims["sub"].(string)
		// The keyed subject is opaque: never a raw internal user ID.
		aud, _ := claims["aud"].([]any)
		if len(sub) != 43 || claims["client_id"] != clientID || claims["iss"] != origin || len(aud) != 1 || aud[0] != resource {
			t.Fatal("USER-key exchange JWT claims", claims)
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if len(signature) != 64 || !ecdsa.Verify(&served, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			t.Fatal("USER-key exchange JWT signature does not verify with the served key")
		}
	}
}
