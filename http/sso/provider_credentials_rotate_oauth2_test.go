package ssohttp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func providerCredentialsRotateOAuth2Fixture(t *testing.T, referenceOffset ...time.Duration) (ProviderCredentialsRotateConfig, *providerCredentialsRotateTestOwner, *providerCredentialsRotateTestIngress, *providerCredentialsRotateTestRate, func(string) *http.Request, string, sso.CredentialReferenceContext) {
	t.Helper()
	config, owner, ingress, rate, request, body := providerCredentialsRotateFixture(t, referenceOffset...)
	qualified, err := providerCredentialsRotateDecodeTest(t, body, ingress)
	if err != nil {
		t.Fatal("qualify existing static reference fixture", err)
	}
	binding := qualified.CredentialReference.Context()
	binding.Protocol = "oauth2"
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte{0x42}, 32)
	defer clear(plain)
	sealed, err := ingress.service.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: plain, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	originalWire, err := qualified.CredentialReference.EncryptedEnvelope().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	body = strings.Replace(body, base64.RawURLEncoding.EncodeToString(originalWire), base64.RawURLEncoding.EncodeToString(wire), 1)
	ingress.calls, ingress.wire, ingress.binding = 0, nil, sso.CredentialReferenceContext{}
	return config, owner, ingress, rate, request, body, binding
}

func providerCredentialsRotateOAuth2Router(t *testing.T, config ProviderCredentialsRotateConfig) (http.Handler, identityhttp.OpenAPIDocument, identityhttp.Feature) {
	t.Helper()
	feature, err := NewProviderCredentialsRotateOAuth2Feature(config)
	if err != nil {
		t.Fatal("select configured OAuth2 credentials rotation", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	return handler, document, feature
}

func TestProviderCredentialsRotateOAuth2HTTPPreservesOriginalQualifiedCustodyAndRetry(t *testing.T) {
	config, owner, ingress, rate, request, body, binding := providerCredentialsRotateOAuth2Fixture(t)
	handler, _, _ := providerCredentialsRotateOAuth2Router(t, config)
	var first []byte
	for attempt := range 2 {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request(body))
		if response.Code != http.StatusOK || owner.calls != attempt+1 || ingress.calls != attempt+1 || rate.calls != attempt+1 {
			t.Fatalf("original OAuth2 rotation/recovery status=%d owner=%d ingress=%d rate=%d", response.Code, owner.calls, ingress.calls, rate.calls)
		}
		if owner.request.CredentialReference.Context() != binding || ingress.binding != binding || owner.request.OverlapPolicy.Validate() != nil || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerCredentialsRotateOperation || rate.user != "directory-owner" {
			t.Fatal("OAuth2 selection changed original reference, cookie, synchronizer or shared administrative custody")
		}
		key, err := identity.NewIdempotencyKey([]byte("original-credential-rotation"))
		if err != nil {
			t.Fatal(err)
		}
		want, err := key.Digest([32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		got, err := owner.request.Key.Digest([32]byte{1})
		if err != nil || got != want {
			t.Fatal("OAuth2 transport replaced the original request key", err)
		}
		if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
			t.Fatal("credential rotation exposed cacheable data or issued a session")
		}
		if attempt == 0 {
			first = bytes.Clone(response.Body.Bytes())
		} else if !bytes.Equal(first, response.Body.Bytes()) {
			t.Fatal("transport changed the native owner's exact retained rotation response")
		}
	}
}

func TestProviderCredentialsRotateOAuth2HTTPKeepsProtocolOutOfClosedBodyAndMetadata(t *testing.T) {
	config, owner, ingress, _, request, body, _ := providerCredentialsRotateOAuth2Fixture(t)
	handler, document, feature := providerCredentialsRotateOAuth2Router(t, config)
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFSessionState {
		t.Fatal("OAuth2 selection changed the canonical browser operation policy")
	}
	var definition, doc map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid selected OAuth2 OpenAPI")
	}
	schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	if schema["additionalProperties"] != false || len(properties) != 4 || properties["protocol"] != nil || len(doc["paths"].(map[string]any)) != 1 || doc["paths"].(map[string]any)[providerCredentialsRotatePath] == nil {
		t.Fatal("OAuth2 selection exposed a body protocol selector or a different route")
	}
	if !strings.Contains(definition["summary"].(string), "OAuth2") || !strings.Contains(definition["description"].(string), "Protocol oauth2") {
		t.Fatal("selected OAuth2 wire advertises the wrong fixed ingress profile")
	}
	for _, candidate := range []string{
		strings.Replace(body, `"expectedVersion":3`, `"expectedVersion":3,"protocol":"oidc"`, 1),
		strings.Replace(body, `"credentialReference":{`, `"credentialReference":{"protocol":"oidc",`, 1),
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request(candidate))
		if response.Code != http.StatusBadRequest || owner.calls != 0 || ingress.calls != 0 {
			t.Fatal("body selected a protocol instead of preserving the trusted OAuth2 deployment profile")
		}
	}
}

func TestProviderCredentialsRotateOAuth2HTTPPreservesDefaultOIDCSelection(t *testing.T) {
	config, owner, ingress, _, request, body := providerCredentialsRotateFixture(t)
	legacy, err := newProviderCredentialsRotateHTTP(config)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	legacy.ServeHTTP(response, request(body))
	if response.Code != http.StatusOK || ingress.binding.Protocol != "oidc" || owner.request.CredentialReference.Context().Protocol != "oidc" {
		t.Fatal("additive OAuth2 factory changed the original OIDC selection")
	}
	selected, _, _ := providerCredentialsRotateOAuth2Router(t, config)
	response = httptest.NewRecorder()
	selected.ServeHTTP(response, request(body))
	if response.Code != http.StatusForbidden || owner.calls != 1 || ingress.binding.Protocol != "oauth2" {
		t.Fatal("OAuth2 selection accepted a reference authenticated for the OIDC profile")
	}
}

func TestProviderCredentialsRotateOAuth2HTTPKeepsNativeRecoveryAndFailureOwnership(t *testing.T) {
	config, owner, ingress, rate, request, body, binding := providerCredentialsRotateOAuth2Fixture(t, -2*time.Minute)
	handler, _, _ := providerCredentialsRotateOAuth2Router(t, config)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request(body))
	if response.Code != http.StatusOK || owner.calls != 1 || ingress.binding != binding || !errors.Is(owner.request.CredentialReference.ValidateAt(config.Now()), sso.ErrForbidden) {
		t.Fatal("transport renewed or rejected the original expired OAuth2 reference before native recovery")
	}
	for _, nativeErr := range []error{sso.ErrForbidden, sso.ErrConflict, sso.ErrUnavailable} {
		owner.err = nativeErr
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request(body))
		if response.Code < 400 || response.Header().Get("Set-Cookie") != "" || strings.Contains(response.Body.String(), "configured-provider") {
			t.Fatal("native refusal disclosed a successor or activated local session custody")
		}
	}
	owner.err = nil
	owner.result.Completion.Outcome = identity.CommitOutcomeUnknown
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request(body))
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "configured-provider") {
		t.Fatal("unresolved native OAuth2 outcome disclosed a credential successor")
	}
	beforeOwner, beforeIngress := owner.calls, ingress.calls
	rate.err = identityhttp.ErrRateLimited
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request(body))
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || owner.calls != beforeOwner || ingress.calls != beforeIngress {
		t.Fatal("shared admin-rate denial reached OAuth2 ingress or mutation")
	}
}

func TestProviderCredentialsRotateOAuth2HTTPRequiresOriginalBrowserCustody(t *testing.T) {
	for _, missing := range []string{"Cookie", "Origin", "X-CSRF-Token", "Idempotency-Key"} {
		t.Run(missing, func(t *testing.T) {
			config, owner, ingress, rate, request, body, _ := providerCredentialsRotateOAuth2Fixture(t)
			handler, _, _ := providerCredentialsRotateOAuth2Router(t, config)
			input := request(body)
			input.Header.Del(missing)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, input)
			if response.Code < 400 || owner.calls != 0 || ingress.calls != 0 || rate.calls != 0 {
				t.Fatal("missing original browser custody reached selected OAuth2 credentials")
			}
		})
	}
}

func TestProviderCredentialsRotateOAuth2FeatureRejectsIncompleteSelectionWithoutIO(t *testing.T) {
	config, owner, ingress, rate, _, _, _ := providerCredentialsRotateOAuth2Fixture(t)
	config.Owner = nil
	if _, err := NewProviderCredentialsRotateOAuth2Feature(config); !errors.Is(err, identityhttp.ErrInvalidInput) || owner.calls != 0 || ingress.calls != 0 || rate.calls != 0 {
		t.Fatal("incomplete explicit OAuth2 selection performed ingress or native work", err)
	}
	if _, err := json.Marshal(ProviderCredentialsRotateRequest{}); !errors.Is(err, sso.ErrSensitiveSerialization) || !reflect.DeepEqual(owner.request, ProviderCredentialsRotateRequest{}) {
		t.Fatal("OAuth2 selection changed credential-request redaction", err)
	}
}
