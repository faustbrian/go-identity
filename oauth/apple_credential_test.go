package oauth_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-identity/oauth"
)

const appleNativeClientID = "com.example.native"

func appleCredentialKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func appleCredentialConfig(key *rsa.PrivateKey) oauth.AppleCredentialConfig {
	return oauth.AppleCredentialConfig{
		ClientID: appleNativeClientID,
		KeySet:   &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}},
		Clock:    fixedClock{testNow}, ClockSkew: time.Second, Timeout: time.Second,
	}
}

func appleCredentialClaims() map[string]any {
	return map[string]any{
		"iss": "https://appleid.apple.com", "sub": "exact-apple-subject",
		"aud": appleNativeClientID, "iat": testNow.Unix(),
		"exp": testNow.Add(time.Minute).Unix(), "nonce": testNonce,
	}
}

func appleCredentialToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) []byte {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	message := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(message + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func assertAppleCredentialFailure(t *testing.T, got oauth.AppleCredentialIdentity, err error, kind oauth.ErrorKind) {
	t.Helper()
	var rejected *oauth.Error
	if !errors.As(err, &rejected) || rejected.Kind() != kind {
		t.Fatalf("wrong Apple credential rejection: %v", err)
	}
	when, present := got.AuthenticationTime()
	if got.ProviderID() != "" || got.Subject() != "" || got.Issuer() != "" || got.ClientID() != "" ||
		!got.EvidenceExpiresAt().IsZero() || !got.IDTokenIssuedAt().IsZero() || !got.IDTokenExpiresAt().IsZero() ||
		present || !when.IsZero() {
		t.Fatal("failed Apple credential yielded identity or client evidence")
	}
}

func TestAppleCredentialVerifiedIdentityBindsExactNativeClient(t *testing.T) {
	key := appleCredentialKey(t)
	verifier, err := oauth.NewAppleCredentialVerifier(appleCredentialConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	for _, hasAuthenticationTime := range []bool{false, true} {
		t.Run(fmt.Sprintf("auth_time=%t", hasAuthenticationTime), func(t *testing.T) {
			claims := appleCredentialClaims()
			claims["email"], claims["email_verified"], claims["scope"] = "display@example.invalid", false, "invented-scope"
			claims["azp"] = appleNativeClientID
			if hasAuthenticationTime {
				claims["aud"] = []string{appleNativeClientID}
				claims["auth_time"] = testNow.Add(-time.Minute).Unix()
			}
			token := appleCredentialToken(t, key, claims)
			original := bytes.Clone(token)
			got, err := verifier.Verify(context.Background(), oauth.AppleCredential{IDToken: token}, oauth.AppleCredentialNonce{OriginalNonce: testNonce})
			if err != nil {
				t.Fatal(err)
			}
			if got.ProviderID() != "apple" || got.Issuer() != "https://appleid.apple.com" || got.Subject() != "exact-apple-subject" || got.ClientID() != appleNativeClientID {
				t.Fatal("missing exact Apple identity and native-client binding")
			}
			when, present := got.AuthenticationTime()
			if present != hasAuthenticationTime || present && !when.Equal(testNow.Add(-time.Minute)) || !present && !when.IsZero() {
				t.Fatal("authentication-time presence was lost or inferred from iat")
			}
			if !got.IDTokenIssuedAt().Equal(testNow) || !got.IDTokenExpiresAt().Equal(testNow.Add(time.Minute)) || !got.EvidenceExpiresAt().Equal(testNow.Add(time.Minute)) {
				t.Fatal("verified evidence outlived or changed the original signed proof")
			}
			if !bytes.Equal(token, original) {
				t.Fatal("verification modified caller-owned token bytes")
			}
		})
	}
}

func TestAppleCredentialRejectsInvalidProof(t *testing.T) {
	key := appleCredentialKey(t)
	wrongKey := appleCredentialKey(t)
	verifier, err := oauth.NewAppleCredentialVerifier(appleCredentialConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(map[string]any)
		signer *rsa.PrivateKey
	}{
		{"issuer", func(c map[string]any) { c["iss"] = "https://other.example" }, key},
		{"issuer alias", func(c map[string]any) { c["iss"] = "appleid.apple.com" }, key},
		{"audience", func(c map[string]any) { c["aud"] = "com.example.other" }, key},
		{"authorized party", func(c map[string]any) { c["azp"] = "com.example.other" }, key},
		{"null authorized party", func(c map[string]any) { c["azp"] = nil }, key},
		{"additional audience without azp", func(c map[string]any) { c["aud"] = []string{appleNativeClientID, "com.example.other"} }, key},
		{"additional audience with azp", func(c map[string]any) {
			c["aud"] = []string{appleNativeClientID, "com.example.other"}
			c["azp"] = appleNativeClientID
		}, key},
		{"nonce mismatch", func(c map[string]any) { c["nonce"] = strings.Repeat("x", 43) }, key},
		{"missing nonce", func(c map[string]any) { delete(c, "nonce") }, key},
		{"nonce is not implicitly hashed", func(c map[string]any) {
			digest := sha256.Sum256([]byte(testNonce))
			c["nonce"] = base64.RawURLEncoding.EncodeToString(digest[:])
		}, key},
		{"empty subject", func(c map[string]any) { c["sub"] = "" }, key},
		{"missing issuance", func(c map[string]any) { delete(c, "iat") }, key},
		{"future issuance", func(c map[string]any) { c["iat"] = testNow.Add(2 * time.Minute).Unix() }, key},
		{"missing expiry", func(c map[string]any) { delete(c, "exp") }, key},
		{"expired", func(c map[string]any) { c["exp"] = testNow.Add(-2 * time.Minute).Unix() }, key},
		{"expiry at current time", func(c map[string]any) { c["exp"] = testNow.Unix() }, key},
		{"future not before", func(c map[string]any) { c["nbf"] = testNow.Add(2 * time.Minute).Unix() }, key},
		{"future authentication", func(c map[string]any) { c["auth_time"] = testNow.Add(2 * time.Minute).Unix() }, key},
		{"signature", func(map[string]any) {}, wrongKey},
		{"access hash without companion", func(c map[string]any) { c["at_hash"] = "unavailable-original-access-token" }, key},
		{"code hash without companion", func(c map[string]any) { c["c_hash"] = "unavailable-original-code" }, key},
		{"null access hash", func(c map[string]any) { c["at_hash"] = nil }, key},
		{"null code hash", func(c map[string]any) { c["c_hash"] = nil }, key},
		{"empty code hash", func(c map[string]any) { c["c_hash"] = "" }, key},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := appleCredentialClaims()
			tc.change(claims)
			got, err := verifier.Verify(context.Background(), oauth.AppleCredential{IDToken: appleCredentialToken(t, tc.signer, claims)}, oauth.AppleCredentialNonce{OriginalNonce: testNonce})
			assertAppleCredentialFailure(t, got, err, oauth.InvalidProof)
		})
	}
}

type appleCredentialKeySetFunc func(context.Context, string) ([]byte, error)

func (f appleCredentialKeySetFunc) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	return f(ctx, token)
}

func TestAppleCredentialRejectsOtherSigningAlgorithms(t *testing.T) {
	key := appleCredentialKey(t)
	var signatures atomic.Int32
	config := appleCredentialConfig(key)
	config.KeySet = appleCredentialKeySetFunc(func(context.Context, string) ([]byte, error) {
		signatures.Add(1)
		return nil, errors.New("unexpected signature verification")
	})
	verifier, err := oauth.NewAppleCredentialVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := esToken(t, ecKey, appleCredentialClaims())
	got, err := verifier.Verify(context.Background(), oauth.AppleCredential{IDToken: []byte(token)}, oauth.AppleCredentialNonce{OriginalNonce: testNonce})
	assertAppleCredentialFailure(t, got, err, oauth.InvalidProof)
	if signatures.Load() != 0 {
		t.Fatal("non-Apple signing algorithm reached the configured key source")
	}
}

func TestAppleCredentialRejectsInvalidConfiguration(t *testing.T) {
	key := appleCredentialKey(t)
	cases := []struct {
		name   string
		change func(*oauth.AppleCredentialConfig)
	}{
		{"missing client", func(c *oauth.AppleCredentialConfig) { c.ClientID = "" }},
		{"client control", func(c *oauth.AppleCredentialConfig) { c.ClientID = "native\nclient" }},
		{"oversized client", func(c *oauth.AppleCredentialConfig) { c.ClientID = strings.Repeat("x", 1025) }},
		{"missing keys", func(c *oauth.AppleCredentialConfig) { c.KeySet = nil }},
		{"typed nil keys", func(c *oauth.AppleCredentialConfig) { var keys *coreoidc.StaticKeySet; c.KeySet = keys }},
		{"negative timeout", func(c *oauth.AppleCredentialConfig) { c.Timeout = -time.Second }},
		{"excess timeout", func(c *oauth.AppleCredentialConfig) { c.Timeout = 31 * time.Second }},
		{"negative skew", func(c *oauth.AppleCredentialConfig) { c.ClockSkew = -time.Second }},
		{"excess skew", func(c *oauth.AppleCredentialConfig) { c.ClockSkew = 6 * time.Minute }},
		{"undersized token bound", func(c *oauth.AppleCredentialConfig) { c.MaxTokenBytes = 255 }},
		{"oversized token bound", func(c *oauth.AppleCredentialConfig) { c.MaxTokenBytes = 16<<10 + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := appleCredentialConfig(key)
			tc.change(&config)
			got, err := oauth.NewAppleCredentialVerifier(config)
			var rejected *oauth.Error
			if got != nil || !errors.As(err, &rejected) || rejected.Kind() != oauth.InvalidInput {
				t.Fatalf("invalid Apple verifier configuration accepted: %v", err)
			}
		})
	}
}

func TestAppleCredentialPreflightBoundsBeforeSignature(t *testing.T) {
	key := appleCredentialKey(t)
	config := appleCredentialConfig(key)
	config.MaxTokenBytes = 1024
	var signatures atomic.Int32
	keys := config.KeySet
	config.KeySet = appleCredentialKeySetFunc(func(ctx context.Context, token string) ([]byte, error) {
		signatures.Add(1)
		return keys.VerifySignature(ctx, token)
	})
	verifier, err := oauth.NewAppleCredentialVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	credential := oauth.AppleCredential{IDToken: appleCredentialToken(t, key, appleCredentialClaims())}
	nonce := oauth.AppleCredentialNonce{OriginalNonce: testNonce}
	for _, token := range [][]byte{nil, bytes.Repeat([]byte{'x'}, 1025)} {
		got, err := verifier.Verify(context.Background(), oauth.AppleCredential{IDToken: token}, nonce)
		assertAppleCredentialFailure(t, got, err, oauth.InvalidInput)
	}
	for _, original := range []string{"", "wrong", testNonce + "="} {
		got, err := verifier.Verify(context.Background(), credential, oauth.AppleCredentialNonce{OriginalNonce: original})
		assertAppleCredentialFailure(t, got, err, oauth.InvalidInput)
	}
	got, err := verifier.Verify(nil, credential, nonce)
	assertAppleCredentialFailure(t, got, err, oauth.InvalidInput)
	var absent *oauth.AppleCredentialVerifier
	got, err = absent.Verify(context.Background(), credential, nonce)
	assertAppleCredentialFailure(t, got, err, oauth.InvalidInput)
	var zero oauth.AppleCredentialVerifier
	got, err = zero.Verify(context.Background(), credential, nonce)
	assertAppleCredentialFailure(t, got, err, oauth.InvalidInput)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err = verifier.Verify(ctx, credential, nonce)
	assertAppleCredentialFailure(t, got, err, oauth.Unavailable)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("Apple preflight cancellation cause lost")
	}
	if signatures.Load() != 0 {
		t.Fatal("invalid local inputs reached signature verification")
	}
	got, err = verifier.Verify(context.Background(), credential, nonce)
	if err != nil || got.ClientID() != appleNativeClientID || signatures.Load() != 1 {
		t.Fatalf("bounded valid proof failed after preflight refusals: %v", err)
	}
}

func TestAppleCredentialCancellationDuringSignature(t *testing.T) {
	key := appleCredentialKey(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	config := appleCredentialConfig(key)
	keys := config.KeySet
	config.KeySet = appleCredentialKeySetFunc(func(ctx context.Context, token string) ([]byte, error) {
		payload, err := keys.VerifySignature(ctx, token)
		cancel()
		return payload, err
	})
	verifier, err := oauth.NewAppleCredentialVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(ctx, oauth.AppleCredential{IDToken: appleCredentialToken(t, key, appleCredentialClaims())}, oauth.AppleCredentialNonce{OriginalNonce: testNonce})
	assertAppleCredentialFailure(t, got, err, oauth.Unavailable)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("Apple signature-time cancellation cause lost")
	}
}

func TestAppleCredentialDeadlineAndSecretSafety(t *testing.T) {
	key := appleCredentialKey(t)
	config := appleCredentialConfig(key)
	config.KeySet = appleCredentialKeySetFunc(func(ctx context.Context, _ string) ([]byte, error) {
		if _, present := ctx.Deadline(); !present {
			t.Error("Apple signature verification has no bounded context")
		}
		return nil, errors.New("upstream-secret-error")
	})
	verifier, err := oauth.NewAppleCredentialVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	credential := oauth.AppleCredential{IDToken: appleCredentialToken(t, key, appleCredentialClaims())}
	nonce := oauth.AppleCredentialNonce{OriginalNonce: testNonce}
	got, err := verifier.Verify(context.Background(), credential, nonce)
	assertAppleCredentialFailure(t, got, err, oauth.InvalidProof)
	if strings.Contains(err.Error(), "upstream-secret-error") {
		t.Fatal("Apple key-source diagnostics escaped the proof boundary")
	}
	validVerifier, err := oauth.NewAppleCredentialVerifier(appleCredentialConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := validVerifier.Verify(context.Background(), credential, nonce)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{config, verifier, credential, nonce, verified, got} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			formatted := fmt.Sprintf(verb, value)
			for _, secret := range []string{string(credential.IDToken), testNonce, appleNativeClientID, verified.Subject()} {
				if strings.Contains(formatted, secret) {
					t.Fatal("Apple token, nonce or client binding disclosed in diagnostics")
				}
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("opaque Apple verification input or output serialized")
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("opaque Apple verification input or output serialized as text")
		}
	}
}
