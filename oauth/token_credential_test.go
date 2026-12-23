package oauth_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-identity/oauth"
)

const platformAudience = "com.example.ios"

func tokenCredentialProvider(t *testing.T, key *ecdsa.PrivateKey, audiences ...string) *oauth.OIDCProvider {
	t.Helper()
	c := providerConfig(t, "https://issuer.example/token", nil, key)
	c.PlatformAudiences = audiences
	p, err := oauth.NewOIDCProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func platformClaims() map[string]any {
	claims := oidcClaims()
	claims["aud"] = platformAudience
	return claims
}

func requireTokenKind(t *testing.T, err error, want oauth.ErrorKind, why string) {
	t.Helper()
	var failure *oauth.Error
	if !errors.As(err, &failure) || failure.Kind() != want {
		t.Fatalf("%s: got %v, want %s", why, err, want)
	}
}

func TestVerifyTokenCredentialAcceptsAllowlistedPlatformToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := tokenCredentialProvider(t, key, platformAudience, "com.example.android")
	token := esToken(t, key, platformClaims())
	issuedAfter := testNow.Add(-30 * time.Second)
	got, err := p.VerifyTokenCredential(t.Context(), oauth.TokenCredential{IDToken: []byte(token), Audience: platformAudience}, testNonce, issuedAfter)
	if err != nil {
		t.Fatal("allowlisted platform token rejected", err)
	}
	if got.ProviderID() != "generic" || got.Issuer() != "https://issuer.example" || got.Subject() != "provider-subject" || !got.IDTokenIssuedAt().Equal(time.Unix(testNow.Unix(), 0).UTC()) {
		t.Fatal("verified identity lost provider, issuer, subject or issue time")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", oauth.TokenCredential{IDToken: []byte(token)}, oauth.TokenCredential{IDToken: []byte(token)}, oauth.TokenCredential{IDToken: []byte(token)}), token) {
		t.Fatal("credential formatting disclosed the token")
	}
	if _, err := (oauth.TokenCredential{IDToken: []byte(token)}).MarshalJSON(); err == nil {
		t.Fatal("credential allowed JSON serialization")
	}
}

func TestVerifyTokenCredentialRefusesUnprovenTokens(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := tokenCredentialProvider(t, key, platformAudience)
	issuedAfter := testNow.Add(-30 * time.Second)
	with := func(change func(map[string]any)) string {
		claims := platformClaims()
		change(claims)
		return esToken(t, key, claims)
	}
	rs256Header := func(token string) string {
		parts := strings.Split(token, ".")
		parts[0] = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
		return strings.Join(parts, ".")
	}
	cases := map[string]struct {
		token, audience, nonce string
		issuedAfter            time.Time
	}{
		"audience outside allowlist":  {token: with(func(c map[string]any) { c["aud"] = "com.example.other" }), audience: "com.example.other", nonce: testNonce, issuedAfter: issuedAfter},
		"requested audience mismatch": {token: with(func(c map[string]any) { c["aud"] = "com.example.other" }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"web client audience":         {token: oidcTokenFor(t, key), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"multiple audiences no azp":   {token: with(func(c map[string]any) { c["aud"] = []string{platformAudience, "com.example.other"} }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"wrong issuer":                {token: with(func(c map[string]any) { c["iss"] = "https://attacker.example" }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"expired":                     {token: with(func(c map[string]any) { c["exp"] = testNow.Add(-2 * time.Minute).Unix() }), audience: platformAudience, nonce: testNonce, issuedAfter: testNow.Add(-time.Hour)},
		"issued in the future":        {token: with(func(c map[string]any) { c["iat"] = testNow.Add(2 * time.Minute).Unix() }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"not yet valid":               {token: with(func(c map[string]any) { c["nbf"] = testNow.Add(2 * time.Minute).Unix() }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"issued before transaction":   {token: with(func(c map[string]any) { c["iat"] = testNow.Add(-10 * time.Minute).Unix() }), audience: platformAudience, nonce: testNonce, issuedAfter: testNow.Add(-5 * time.Minute)},
		"missing nonce":               {token: with(func(c map[string]any) { delete(c, "nonce") }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"other transaction nonce":     {token: platformTokenWithNonce(t, key, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"unpinned algorithm header":   {token: rs256Header(esToken(t, key, platformClaims())), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"untrusted signing key":       {token: esToken(t, other, platformClaims()), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
		"missing subject":             {token: with(func(c map[string]any) { delete(c, "sub") }), audience: platformAudience, nonce: testNonce, issuedAfter: issuedAfter},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := p.VerifyTokenCredential(t.Context(), oauth.TokenCredential{IDToken: []byte(c.token), Audience: c.audience}, c.nonce, c.issuedAfter)
			requireTokenKind(t, err, oauth.InvalidProof, name)
			if got.Subject() != "" {
				t.Fatal("refused token returned an identity")
			}
		})
	}
}

func TestVerifyTokenCredentialRefusesUnsupportedInput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := []byte(esToken(t, key, platformClaims()))
	disabled := tokenCredentialProvider(t, key)
	if _, err := disabled.VerifyTokenCredential(t.Context(), oauth.TokenCredential{IDToken: token, Audience: platformAudience}, testNonce, testNow); err == nil {
		t.Fatal("a provider without platform audiences accepted a token credential")
	}
	p := tokenCredentialProvider(t, key, platformAudience)
	for name, in := range map[string]struct {
		c     oauth.TokenCredential
		nonce string
		after time.Time
	}{
		"empty token":     {c: oauth.TokenCredential{Audience: platformAudience}, nonce: testNonce, after: testNow},
		"oversized token": {c: oauth.TokenCredential{IDToken: make([]byte, 16<<10+1), Audience: platformAudience}, nonce: testNonce, after: testNow},
		"empty audience":  {c: oauth.TokenCredential{IDToken: token}, nonce: testNonce, after: testNow},
		"short nonce":     {c: oauth.TokenCredential{IDToken: token, Audience: platformAudience}, nonce: "short", after: testNow},
		"zero start":      {c: oauth.TokenCredential{IDToken: token, Audience: platformAudience}, nonce: testNonce},
	} {
		requireTokenKind(t, func() error {
			_, err := p.VerifyTokenCredential(t.Context(), in.c, in.nonce, in.after)
			return err
		}(), oauth.InvalidInput, name)
	}
	for name, audiences := range map[string][]string{
		"duplicate": {platformAudience, platformAudience},
		"empty":     {""},
		"too many":  {"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9"},
	} {
		c := providerConfig(t, "https://issuer.example/token", nil, key)
		c.PlatformAudiences = audiences
		if _, err := oauth.NewOIDCProvider(c); err == nil {
			t.Fatalf("%s platform audience list accepted", name)
		}
	}
}

func oidcTokenFor(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	return esToken(t, key, oidcClaims())
}

func platformTokenWithNonce(t *testing.T, key *ecdsa.PrivateKey, nonce string) string {
	t.Helper()
	claims := platformClaims()
	claims["nonce"] = nonce
	return esToken(t, key, claims)
}
