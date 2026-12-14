package passwordhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func oauthFirstPasswordWireDocument(t *testing.T) (openapi.Document, []byte) {
	t.Helper()
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-oauth_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	wire := oauthFirstPasswordWire(OAuthFirstPasswordConfig{Cookie: cookie, Origin: "https://private-runtime.invalid", Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumDecodedBytes: 4096}}})
	definition := json.RawMessage(wire.Definition)
	schemes := make(map[string]json.RawMessage)
	for _, scheme := range wire.SecuritySchemes {
		schemes[scheme.Name] = scheme.Definition
	}
	data, err := json.Marshal(map[string]any{"openapi": "3.1.1", "info": map[string]any{"title": "Identity", "version": "1"}, "paths": map[string]any{"/v1/password/set": map[string]any{"post": definition}}, "components": map[string]any{"securitySchemes": schemes}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := openapi.ParseJSON(t.Context(), bytes.NewReader(data), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return doc, data
}

func TestOAuthFirstPasswordFeatureWireKeepsOnlyOriginalCookieInputs(t *testing.T) {
	doc, data := oauthFirstPasswordWireDocument(t)
	if strings.Contains(string(data), "private-runtime.invalid") || strings.Contains(string(data), "FirstPasswordEmailOTPBearer") || strings.Contains(string(data), "sendCommandID") {
		t.Fatal("OAuth wire exposed runtime origins or an OTP/bearer alternative")
	}
	request := doc.Raw()
	for _, key := range []string{"paths", "/v1/password/set", "post", "requestBody", "content", "application/json", "schema"} {
		var ok bool
		request, ok = request.Lookup(key)
		if !ok {
			t.Fatal("OAuth request schema missing", key)
		}
	}
	for _, candidate := range []struct {
		body  string
		valid bool
	}{
		{`{"proofID":"abcdefghijklmnopqrstuv","newPassword":" raw password "}`, true},
		{`{"proofID":"abcdefghijklmnopqrstuv","newPassword":""}`, false},
		{`{"proofID":"abcdefghijklmnopqrstuv","newPassword":"password","userID":"foreign"}`, false},
		{`{"proofID":"abcdefghijklmnopqrstuv","newPassword":"password","proof":{"subject":"foreign"}}`, false},
		{`{"proofID":"abcdefghijklmnopqrstuv","newPassword":"password","idempotencyKey":"other"}`, false},
		{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password"}`, false},
	} {
		instance, err := parse.JSON(t.Context(), strings.NewReader(candidate.body), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), doc, request, instance, validate.InstanceOptions{Direction: validate.DirectionRequest})
		if err != nil || report.Valid() != candidate.valid {
			t.Fatal("closed original-proof request contract changed", err)
		}
	}
	var root struct {
		Paths map[string]map[string]struct {
			Security   []map[string][]string `json:"security"`
			Parameters []struct {
				Name, In string
				Required bool
			} `json:"parameters"`
		} `json:"paths"`
		Components struct {
			SecuritySchemes map[string]map[string]string `json:"securitySchemes"`
		} `json:"components"`
	}
	if json.Unmarshal(data, &root) != nil {
		t.Fatal("invalid OAuth wire document")
	}
	op := root.Paths["/v1/password/set"]["post"]
	if len(root.Paths) != 1 || len(op.Security) != 1 || len(op.Security[0]) != 1 || op.Security[0]["FirstPasswordOAuthCookie"] == nil || len(root.Components.SecuritySchemes) != 1 {
		t.Fatal("wire advertised unselected credential or operation alternatives")
	}
	scheme := root.Components.SecuritySchemes["FirstPasswordOAuthCookie"]
	if scheme["type"] != "apiKey" || scheme["in"] != "cookie" || scheme["name"] != "__Host-oauth_session" {
		t.Fatal("wire changed the configured cookie source")
	}
	if len(op.Parameters) != 3 {
		t.Fatal("wire changed its required original header channels")
	}
	for i, name := range []string{"Idempotency-Key", "Origin", "X-CSRF-Token"} {
		if op.Parameters[i].Name != name || op.Parameters[i].In != "header" || !op.Parameters[i].Required {
			t.Fatal("wire changed a required original header channel")
		}
	}
}

func TestOAuthFirstPasswordFeatureWireRetainsMetadataOnlyOutcomes(t *testing.T) {
	doc, _ := oauthFirstPasswordWireDocument(t)
	for _, candidate := range []struct {
		status, body string
		valid        bool
	}{
		{"200", `{"set":true,"commandID":"BQUFBQUFBQUFBQUFBQUFBQ","commitOutcome":"committed","credentialVersion":1}`, true},
		{"503", `{"set":false,"commandID":"BQUFBQUFBQUFBQUFBQUFBQ","commitOutcome":"unknown","error":"unavailable"}`, true},
		{"503", `{"set":false,"commandID":"BQUFBQUFBQUFBQUFBQUFBQ","commitOutcome":"committed","error":"unavailable"}`, true},
		{"403", `{"set":false,"commitOutcome":"none","error":"origin_or_csrf_denied"}`, true},
		{"403", `{"set":false,"commandID":"BQUFBQUFBQUFBQUFBQUFBQ","commitOutcome":"not_committed","error":"denied"}`, true},
		{"503", `{"set":false,"commitOutcome":"unknown","error":"unavailable"}`, false},
		{"200", `{"set":true,"commandID":"BQUFBQUFBQUFBQUFBQUFBQ","commitOutcome":"committed","credentialVersion":1,"bearer":"forbidden"}`, false},
		{"503", `{"set":false,"commandID":"BQUFBQUFBQUFBQUFBQUFBQ","commitOutcome":"unknown","error":"unavailable","recovery":{}}`, false},
	} {
		schema := doc.Raw()
		for _, key := range []string{"paths", "/v1/password/set", "post", "responses", candidate.status, "content", "application/json", "schema"} {
			schema, _ = schema.Lookup(key)
		}
		instance, err := parse.JSON(context.Background(), strings.NewReader(candidate.body), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), doc, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
		if err != nil || report.Valid() != candidate.valid {
			t.Fatal("metadata-only outcome contract changed", err)
		}
	}
}

func TestOAuthFirstPasswordFeatureCanonicalAdmission(t *testing.T) {
	calls := 0
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/password", OperationID: "identity.password.set", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }), CSRF: policy, MaximumSerializedBytes: 16384})
	if errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("signed identity/http canonical selection does not yet admit identity.password.set with CSRFSessionState/X-CSRF-Token/RefererFallbackDeny; no weaker policy is substituted")
	}
	if err != nil || calls != 0 || op.Record.CSRFOrigin != policy || op.Record.Idempotency != "keyed" || op.Route.Method != http.MethodPost || op.Route.Path != "/v1/password/set" {
		t.Fatal("canonical OAuth first-password profile changed", err)
	}
}

func TestOAuthFirstPasswordFeatureRejectsMissingComposition(t *testing.T) {
	feature, err := NewOAuthFirstPasswordFeature(OAuthFirstPasswordConfig{})
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("missing owners produced a partial OAuth feature")
	}
}
