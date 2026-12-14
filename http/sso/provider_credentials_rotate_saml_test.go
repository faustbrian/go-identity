package ssohttp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func providerCredentialsRotateSAMLFixture(t *testing.T, referenceOffset ...time.Duration) (ProviderCredentialsRotateConfig, *providerCredentialsRotateTestOwner, *providerCredentialsRotateTestIngress, *providerCredentialsRotateTestRate, func(string) *http.Request, string, sso.CredentialReferenceContext) {
	t.Helper()
	config, owner, ingress, rate, request, body, binding := providerCredentialsRotateOAuth2Fixture(t, referenceOffset...)
	var wireBody map[string]json.RawMessage
	var reference map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &wireBody) != nil || json.Unmarshal(wireBody["credentialReference"], &reference) != nil {
		t.Fatal("decode credential reference fixture")
	}
	binding.Protocol, binding.Purpose = "saml", sso.SAMLSigningCredentialPurpose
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
	reference["envelope"], err = json.Marshal(base64.RawURLEncoding.EncodeToString(wire))
	if err != nil {
		t.Fatal(err)
	}
	wireBody["credentialReference"], err = json.Marshal(reference)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(wireBody)
	if err != nil {
		t.Fatal(err)
	}
	return config, owner, ingress, rate, request, string(encoded), binding
}

func providerCredentialsRotateSAMLRouter(t *testing.T, config ProviderCredentialsRotateConfig) (http.Handler, identityhttp.OpenAPIDocument, identityhttp.Feature) {
	t.Helper()
	feature, err := NewProviderCredentialsRotateSAMLFeature(config)
	if err != nil {
		t.Fatal("select configured SAML signing credentials rotation", err)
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

func TestProviderCredentialsRotateSAMLHTTPPreservesCurrentCustodyAndOriginalIntent(t *testing.T) {
	config, owner, ingress, rate, request, body, binding := providerCredentialsRotateSAMLFixture(t)
	handler, _, _ := providerCredentialsRotateSAMLRouter(t, config)
	var first []byte
	for attempt := range 2 {
		input := request(body)
		currentCookie, err := input.Cookie("__Host-identity_session")
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, input)
		if response.Code != http.StatusOK || owner.calls != attempt+1 || ingress.calls != attempt+1 || rate.calls != attempt+1 {
			t.Fatalf("SAML signing rotation status=%d owner=%d ingress=%d rate=%d", response.Code, owner.calls, ingress.calls, rate.calls)
		}
		if ingress.binding != binding || owner.request.CredentialReference.Context() != binding || owner.request.ProviderID != "configured-provider" || owner.request.ExpectedVersion != 3 || owner.request.OverlapPolicy.Validate() != nil {
			t.Fatal("SAML signing selection changed the original authenticated intent")
		}
		currentCSRF, err := owner.browser.CSRF.Reveal()
		if err != nil || owner.browser.Cookie.Token() != currentCookie.Value || currentCSRF != input.Header.Get("X-CSRF-Token") || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.user != "directory-owner" || rate.operation != providerCredentialsRotateOperation {
			t.Fatal("SAML signing handoff changed current invocation custody or shared quota identity")
		}
		key, err := identity.NewIdempotencyKey([]byte(input.Header.Get("Idempotency-Key")))
		if err != nil {
			t.Fatal(err)
		}
		want, err := key.Digest([32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		got, err := owner.request.Key.Digest([32]byte{1})
		if err != nil || got != want {
			t.Fatal("SAML signing handoff replaced the original request key", err)
		}
		if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
			t.Fatal("SAML signing rotation cached its result or issued a session")
		}
		if attempt == 0 {
			first = bytes.Clone(response.Body.Bytes())
		} else if !bytes.Equal(first, response.Body.Bytes()) {
			t.Fatal("SAML signing retry changed the native owner's retained redacted result")
		}
	}
}

func TestProviderCredentialsRotateSAMLHTTPUsesCanonicalClosedWire(t *testing.T) {
	config, _, _, _, _, _, _ := providerCredentialsRotateSAMLFixture(t)
	_, document, feature := providerCredentialsRotateSAMLRouter(t, config)
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFSessionState {
		t.Fatal("SAML signing selection changed canonical browser policy")
	}
	var definition, doc map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid selected SAML signing OpenAPI")
	}
	schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	if schema["additionalProperties"] != false || len(properties) != 4 || properties["providerID"] == nil || properties["expectedVersion"] == nil || properties["credentialReference"] == nil || properties["overlapPolicy"] == nil || len(doc["paths"].(map[string]any)) != 1 || doc["paths"].(map[string]any)[providerCredentialsRotatePath] == nil {
		t.Fatal("SAML signing selection changed the canonical route or closed request")
	}
	description := definition["description"].(string)
	if !strings.Contains(definition["summary"].(string), "SAML SP signing") || !strings.Contains(description, "Protocol saml, purpose "+sso.SAMLSigningCredentialPurpose) || strings.Contains(description, "purpose client-secret") {
		t.Fatal("selected SAML signing wire advertises the wrong fixed ingress profile")
	}
}

func TestProviderCredentialsRotateSAMLHTTPLeavesRecoveryAndRefusalNativeOwned(t *testing.T) {
	config, owner, ingress, rate, request, body, binding := providerCredentialsRotateSAMLFixture(t, -2*time.Minute)
	handler, _, _ := providerCredentialsRotateSAMLRouter(t, config)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request(body))
	if response.Code != http.StatusOK || ingress.binding != binding || !errors.Is(owner.request.CredentialReference.ValidateAt(config.Now()), sso.ErrForbidden) {
		t.Fatal("transport renewed or rejected the original expired SAML reference before native recovery")
	}
	for _, tc := range []struct {
		err    error
		status int
	}{{sso.ErrForbidden, http.StatusForbidden}, {sso.ErrConflict, http.StatusConflict}, {sso.ErrUnavailable, http.StatusServiceUnavailable}} {
		owner.err = tc.err
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request(body))
		if response.Code != tc.status || response.Header().Get("Set-Cookie") != "" || strings.Contains(response.Body.String(), "configured-provider") {
			t.Fatal("native SAML signing refusal disclosed a successor or issued a session")
		}
	}
	owner.err = nil
	owner.result.Completion.Outcome = identity.CommitOutcomeUnknown
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request(body))
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "configured-provider") {
		t.Fatal("unresolved native SAML signing outcome disclosed a successor")
	}
	beforeOwner, beforeIngress := owner.calls, ingress.calls
	rate.err = identityhttp.ErrRateLimited
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request(body))
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || owner.calls != beforeOwner || ingress.calls != beforeIngress {
		t.Fatal("shared admin-rate denial reached SAML signing ingress or mutation")
	}
}
