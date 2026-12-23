package reference

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth/providers"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// appleCountingClock is the injected clock; the signer must read it once.
type appleCountingClock struct {
	now   time.Time
	reads atomic.Int32
}

func (c *appleCountingClock) Now() time.Time {
	c.reads.Add(1)
	return c.now
}

// identity.oauth.provider-apple-client-secret-sign in the Reference shape:
// the signer runs over a secret-envelope service built from the deployment's
// ReferenceDependencies.EnvelopeKeys exactly as Reference features build
// theirs, and an independent verifier checks the exact compact JWS. The
// operation is direct only: the catalog gives it no route, and the Reference
// server's OpenAPI document never carries it. This is controlled evidence
// with a generated key, not live Apple interoperability.
func TestReferenceAppleClientSecretSignOverDeploymentEnvelope(t *testing.T) {
	c, d, f := serverFixture(t)
	wrapping := make([]byte, 32)
	if _, err := rand.Read(wrapping); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"apple-wrap-v1": wrapping})
	clear(wrapping)
	if err != nil {
		t.Fatal(err)
	}
	d.EnvelopeKeys = keys
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := providers.NewAppleSigningKeyHandle("vault:apple/reference/key-v1")
	if err != nil {
		t.Fatal(err)
	}
	binding, err := providers.AppleSigningKeyContext(handle)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: der, KeyReference: "apple-wrap-v1", Context: binding})
	clear(der)
	if err != nil {
		t.Fatal(err)
	}
	clock := &appleCountingClock{now: time.Unix(1800000000, 0)}
	signer, err := providers.NewAppleClientSecretSigner(providers.AppleClientSecretSignerConfig{
		Envelope: crypto, Keys: []providers.AppleSigningKeyEnvelope{{Handle: handle, Envelope: sealed}}, Clock: clock, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	request := providers.AppleClientSecretRequest{TeamID: "TEAMID1234", ClientID: "com.example.reference", KeyID: "KEYID12345", SigningKey: handle, Lifetime: 10 * time.Minute}
	result, err := signer.Sign(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if clock.reads.Load() != 1 || !result.IssuedAt.Equal(clock.now) || !result.ExpiresAt.Equal(clock.now.Add(request.Lifetime)) {
		t.Fatal("signer did not read the injected clock exactly once", clock.reads.Load())
	}
	var compact string
	if err := result.Secret.Use(func(b []byte) error { compact = string(b); return nil }); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || strings.Contains(compact, "=") {
		t.Fatal("secret is not an unpadded compact JWS")
	}
	decode := func(part string) []byte {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatal("JWS part is not unpadded base64url", err)
		}
		return raw
	}
	if header := decode(parts[0]); !bytes.Equal(header, []byte(`{"alg":"ES256","kid":"KEYID12345"}`)) {
		t.Fatal("protected header is not exactly alg then kid", string(header))
	}
	wantClaims := `{"iss":"TEAMID1234","iat":1800000000,"exp":1800000600,"aud":"https://appleid.apple.com","sub":"com.example.reference"}`
	if claims := decode(parts[1]); !bytes.Equal(claims, []byte(wantClaims)) {
		t.Fatal("claims are not exactly iss, iat, exp, aud, sub", string(claims))
	}
	signature := decode(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(signature) != 64 || !ecdsa.Verify(&private.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("signature is not a valid 64-byte ES256 R||S over the exact signing input")
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if ecdsa.Verify(&other.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("verifier oracle accepted an unrelated key")
	}

	// A key sealed for a different handle is refused: the envelope context
	// binds the handle, so registering it under another handle cannot sign.
	otherHandle, err := providers.NewAppleSigningKeyHandle("vault:apple/reference/key-v2")
	if err != nil {
		t.Fatal(err)
	}
	misbound, err := providers.NewAppleClientSecretSigner(providers.AppleClientSecretSignerConfig{
		Envelope: crypto, Keys: []providers.AppleSigningKeyEnvelope{{Handle: otherHandle, Envelope: sealed}}, Clock: clock, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	misboundRequest := request
	misboundRequest.SigningKey = otherHandle
	refused, err := misbound.Sign(t.Context(), misboundRequest)
	var classified providers.AppleClientSecretError
	if !errors.As(err, &classified) || classified.Code() != "signer_failure" || !refused.IssuedAt.IsZero() ||
		refused.Secret.Use(func([]byte) error { t.Fatal("refused signing returned a secret"); return nil }) == nil {
		t.Fatal("key sealed for another handle was accepted", err)
	}
	reads := clock.reads.Load()

	// A canceled caller gets no token and no further clock read.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := signer.Sign(canceled, request); err == nil || clock.reads.Load() != reads {
		t.Fatal("canceled signing returned a token or read the clock", err)
	}

	// The operation is direct: no route in the catalog the router admits, and
	// nothing in the Reference server's OpenAPI document.
	raw, err := os.ReadFile("../http/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Operations []struct {
			ID        string  `json:"id"`
			Exposure  string  `json:"exposure"`
			Method    *string `json:"http_method"`
			Path      *string `json:"http_path"`
			OpenAPIID *string `json:"openapi_operation_id"`
		} `json:"operations"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, op := range catalog.Operations {
		if op.ID == "identity.oauth.provider-apple-client-secret-sign" {
			found = true
			if op.Exposure != "direct" || op.Method != nil || op.Path != nil || op.OpenAPIID != nil {
				t.Fatal("Apple client-secret signing is registered as a route")
			}
		}
	}
	if !found {
		t.Fatal("catalog lacks the Apple client-secret operation")
	}
	server, err := NewServer(c, d, f)
	if err != nil {
		t.Fatal(err)
	}
	// The live handler serves no candidate path for the operation, while it
	// does serve the catalog's health route (so 404 is not a blanket refusal).
	health := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://health.example/healthz", nil)
	health.RequestURI, health.RemoteAddr = "/healthz", "127.0.0.1:1234"
	served := httptest.NewRecorder()
	server.Handler().ServeHTTP(served, health)
	if served.Code == http.StatusNotFound {
		t.Fatal("control route is not served; the 404 checks below would prove nothing")
	}
	for _, path := range []string{"/v1/oauth/provider-apple-client-secret-sign", "/v1/oauth/providers/apple/client-secret", "/v1/oauth/apple/client-secret-sign"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://health.example"+path, strings.NewReader("{}"))
		r.RequestURI, r.RemoteAddr = path, "127.0.0.1:1234"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatal("Reference served a candidate Apple client-secret path", path, w.Code)
		}
	}
	if document := server.OpenAPI().JSON(); len(document) == 0 || bytes.Contains(document, []byte("apple-client-secret")) || bytes.Contains(document, []byte("appleid.apple.com")) {
		t.Fatal("Reference OpenAPI document carries Apple client-secret signing", len(document))
	}
}
