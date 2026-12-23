package ssohttp

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-sso"
)

const breakGlassIssueBody = `{"organizationID":"configured-org","policyVersion":7,"recipient":"named-recipient","reason":"  restore owner access  "}`

func breakGlassIssueTestDecode(input string, key identity.IdempotencyKey) (BreakGlassIssueRequest, error) {
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes: 8192, MaximumURLBytes: 2048,
		MaximumBodyBytes: 8192, MaximumDecodedBytes: 4096,
		MaximumFields: 8, MaximumDepth: 2,
	})
	if err != nil {
		return BreakGlassIssueRequest{}, err
	}
	// Match the origin-form request target delivered by the HTTPS server;
	// RequestDecoder rejects absolute RequestURI aliases before parsing JSON.
	request := httptest.NewRequest("POST", "/v1/sso/break-glass/issue", strings.NewReader(input))
	request.Host, request.TLS = "tenant.example", &tls.ConnectionState{}
	request.Header.Set("Content-Type", "application/json")
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, request)
	if err != nil {
		return BreakGlassIssueRequest{}, err
	}
	return breakGlassIssueDecode(fields, key)
}

func TestBreakGlassIssueBodyPreservesOriginalIntent(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("original-browser-issuance"))
	if err != nil {
		t.Fatal(err)
	}
	request, err := breakGlassIssueTestDecode(breakGlassIssueBody, key)
	if err != nil {
		t.Fatal(err)
	}
	if request.OrganizationID != "configured-org" || request.PolicyVersion != 7 || request.Recipient != "named-recipient" || request.Reason != "  restore owner access  " || request.Key != key {
		t.Fatal("original organization, revision, recipient, reason or retry key changed")
	}
}

func TestBreakGlassIssueBodyClosedBoundedNativeProfile(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("original-browser-issuance"))
	if err != nil {
		t.Fatal(err)
	}
	change := func(before, after string) string { return strings.Replace(breakGlassIssueBody, before, after, 1) }
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"last policy revision", change(`"policyVersion":7`, `"policyVersion":18446744073709551614`), true},
		{"zero policy revision", change(`"policyVersion":7`, `"policyVersion":0`), false},
		{"exhausted policy revision", change(`"policyVersion":7`, `"policyVersion":18446744073709551615`), false},
		{"overflow policy revision", change(`"policyVersion":7`, `"policyVersion":18446744073709551616`), false},
		{"negative policy revision", change(`"policyVersion":7`, `"policyVersion":-1`), false},
		{"fractional policy revision", change(`"policyVersion":7`, `"policyVersion":7.0`), false},
		{"exponent policy revision", change(`"policyVersion":7`, `"policyVersion":7e0`), false},
		{"string policy revision", change(`"policyVersion":7`, `"policyVersion":"7"`), false},
		{"null policy revision", change(`"policyVersion":7`, `"policyVersion":null`), false},
		{"missing organization", change(`"organizationID":"configured-org",`, ""), false},
		{"empty organization", change(`"configured-org"`, `""`), false},
		{"null organization", change(`"configured-org"`, `null`), false},
		{"organization maximum", change(`configured-org`, strings.Repeat("o", 128)), true},
		{"organization overflow", change(`configured-org`, strings.Repeat("o", 129)), false},
		{"organization whitespace", change(`configured-org`, "configured org"), false},
		{"organization unicode", change(`configured-org`, "configured-é"), false},
		{"missing recipient", change(`"recipient":"named-recipient",`, ""), false},
		{"empty recipient", change(`"named-recipient"`, `""`), false},
		{"null recipient", change(`"named-recipient"`, `null`), false},
		{"recipient maximum", change(`named-recipient`, strings.Repeat("r", 128)), true},
		{"recipient overflow", change(`named-recipient`, strings.Repeat("r", 129)), false},
		{"recipient whitespace", change(`named-recipient`, "named recipient"), false},
		{"recipient control", change(`named-recipient`, `named\u007frecipient`), false},
		{"recipient utf8", change(`named-recipient`, `empfänger`), true},
		{"recipient C0 control", change(`named-recipient`, `named\u0007recipient`), false},
		{"expiry", change(`"policyVersion":7`, `"policyVersion":7,"expiresAt":"2030-01-01T00:10:00Z"`), true},
		{"expiry offset", change(`"policyVersion":7`, `"policyVersion":7,"expiresAt":"2030-01-01T01:10:00+01:00"`), false},
		{"expiry subsecond", change(`"policyVersion":7`, `"policyVersion":7,"expiresAt":"2030-01-01T00:10:00.5Z"`), false},
		{"expiry number", change(`"policyVersion":7`, `"policyVersion":7,"expiresAt":1893456600`), false},
		{"expiry null", change(`"policyVersion":7`, `"policyVersion":7,"expiresAt":null`), false},
		{"line separator reason", change(`"  restore owner access  "`, `"restore\u2028access"`), false},
		{"paragraph separator reason", change(`"  restore owner access  "`, `"restore\u2029access"`), false},
		{"format character reason", change(`"  restore owner access  "`, `"restore\u200baccess"`), false},
		{"missing reason", change(`,"reason":"  restore owner access  "`, ""), false},
		{"null reason", change(`"  restore owner access  "`, `null`), false},
		{"blank reason", change(`"  restore owner access  "`, `" \u2003 "`), false},
		{"control reason", change(`"  restore owner access  "`, `"restore\naccess"`), false},
		{"unicode control reason", change(`"  restore owner access  "`, `"restore\u0085access"`), false},
		{"maximum ascii reason", change(`  restore owner access  `, strings.Repeat("r", 1024)), true},
		{"overflow ascii reason", change(`  restore owner access  `, strings.Repeat("r", 1025)), false},
		{"maximum utf8 reason", change(`  restore owner access  `, strings.Repeat("é", 512)), true},
		{"overflow utf8 reason", change(`  restore owner access  `, strings.Repeat("é", 513)), false},
		{"invalid utf8 reason", change(`  restore owner access  `, string([]byte{0xff})), false},
		{"unpaired surrogate reason", change(`  restore owner access  `, `\ud800`), false},
		{"trailing object", breakGlassIssueBody + `{}`, false},
		{"array root", `[]`, false},
		{"null root", `null`, false},
		{"duplicate member", change(`"policyVersion":7`, `"policyVersion":7,"policyVersion":7`), false},
		{"case alias member", change(`"policyVersion":7`, `"policyVersion":7,"PolicyVersion":7`), false},
		{"wrong member casing", change(`"policyVersion":7`, `"PolicyVersion":7`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, err := breakGlassIssueTestDecode(tc.body, key)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
			if err != nil && request != (BreakGlassIssueRequest{}) {
				t.Fatal("invalid body retained partial request or retry key")
			}
		})
	}
	for _, field := range []string{"commandID", "tenantID", "actorID", "userID", "role", "permission", "csrf", "cookie", "credential", "capability", "expiresAt", "expiry", "maximumAge", "idempotencyKey"} {
		t.Run("forbidden "+field, func(t *testing.T) {
			body := strings.TrimSuffix(breakGlassIssueBody, "}") + `,"` + field + `":"caller-value"}`
			request, err := breakGlassIssueTestDecode(body, key)
			if err == nil || request != (BreakGlassIssueRequest{}) {
				t.Fatal("caller-controlled authority, secret, expiry or command identity accepted")
			}
		})
	}
	if request, err := breakGlassIssueTestDecode(breakGlassIssueBody, identity.IdempotencyKey{}); !errors.Is(err, identityhttp.ErrInvalidInput) || request != (BreakGlassIssueRequest{}) {
		t.Fatal("missing required native retry key accepted")
	}
}

func TestBreakGlassIssueRequestProtectsReason(t *testing.T) {
	key, _ := identity.NewIdempotencyKey([]byte("original-browser-issuance"))
	request, err := breakGlassIssueTestDecode(breakGlassIssueBody, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(format, request), request.Reason) {
			t.Fatal("diagnostics disclosed the protected reason")
		}
	}
	if _, err := json.Marshal(request); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("request serialized its protected reason")
	}
	if _, err := request.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("request text serialization disclosed its protected reason")
	}
}

func TestBreakGlassIssueWireClosedRevealAndRetryProfiles(t *testing.T) {
	wire := breakGlassIssueWire("__Host-owner-session")
	var definition map[string]any
	if wire == nil || json.Unmarshal(wire.Definition, &definition) != nil {
		t.Fatal("invalid break-glass issuance wire")
	}
	if definition["operationId"] != "identity.sso.break-glass.issue" {
		t.Fatal("wire selects a different operation")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	bodyProperties := body["properties"].(map[string]any)
	_, optionalExpiry := bodyProperties["expiresAt"]
	if body["additionalProperties"] != false || !slices.Equal(body["required"].([]any), []any{"organizationID", "policyVersion", "recipient", "reason"}) || len(bodyProperties) != 5 || !optionalExpiry {
		t.Fatal("wire accepts caller-selected authority or command identity, or lost the optional bounded expiry")
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["in"] != "header" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("original key is not exactly one required header")
	}
	responses := definition["responses"].(map[string]any)
	result := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	profiles := result["oneOf"].([]any)
	if len(profiles) != 2 {
		t.Fatal("fresh reveal and committed retry are not distinct profiles")
	}
	for i, raw := range profiles {
		profile := raw.(map[string]any)
		properties := profile["properties"].(map[string]any)
		if profile["additionalProperties"] != false || properties["commitOutcome"].(map[string]any)["const"] != "committed" {
			t.Fatal("uncommitted or open success projection")
		}
		required := profile["required"].([]any)
		if !slices.Contains(required, any("commandID")) || !slices.Contains(required, any("commitOutcome")) {
			t.Fatal("original committed command metadata missing")
		}
		_, capability := properties["capability"]
		_, expiry := properties["expiresAt"]
		if i == 0 && (capability || expiry || len(properties) != 3 || len(required) != 2) {
			t.Fatal("committed retry can disclose a capability or invent original expiry")
		}
		if i == 1 && (!capability || !expiry || len(properties) != 5 || !slices.Contains(required, any("capability")) || !slices.Contains(required, any("expiresAt"))) {
			t.Fatal("fresh acknowledged reveal lost capability or original expiry")
		}
	}
	for _, status := range []string{"400", "403", "409", "429", "503"} {
		if responses[status] == nil {
			t.Fatal("missing failure outcome", status)
		}
	}
	var cookie map[string]any
	if len(wire.SecuritySchemes) != 2 || json.Unmarshal(wire.SecuritySchemes[0].Definition, &cookie) != nil || cookie["in"] != "cookie" || cookie["name"] != "__Host-owner-session" {
		t.Fatal("wire does not require the original configured session cookie")
	}
}

func FuzzBreakGlassIssueBody(f *testing.F) {
	for _, seed := range []string{breakGlassIssueBody, `{}`, `{"reason":null}`,
		strings.Replace(breakGlassIssueBody, `"policyVersion":7`, `"policyVersion":7,"expiresAt":"2030-01-01T00:10:00Z"`, 1), strings.Replace(breakGlassIssueBody, `"policyVersion":7`, `"policyVersion":18446744073709551615`, 1)} {
		f.Add(seed)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-browser-issuance"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			return
		}
		request, err := breakGlassIssueTestDecode(input, key)
		if err != nil {
			if request != (BreakGlassIssueRequest{}) {
				t.Fatal("invalid input retained partial request")
			}
			return
		}
		if request.Key != key || request.PolicyVersion == 0 || request.PolicyVersion == math.MaxUint64 || len(request.OrganizationID) == 0 || len(request.OrganizationID) > 128 || len(request.Recipient) == 0 || len(request.Recipient) > 128 {
			t.Fatal("accepted unbound request or invalid native identity/revision")
		}
		if strings.IndexFunc(string(request.OrganizationID), func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
			t.Fatal("accepted noncanonical native organization identifier")
		}
		if !sso.ValidBreakGlassRecipient(request.Recipient) {
			t.Fatal("accepted a recipient outside the identity user ID profile")
		}
		if sso.ValidateBreakGlassReason(request.Reason) != nil {
			t.Fatal("accepted reason outside native bounds")
		}
		if !request.ExpiresAt.IsZero() && (request.ExpiresAt.Location() != time.UTC || request.ExpiresAt.Nanosecond() != 0) {
			t.Fatal("accepted an expiry that is not a canonical whole-second UTC instant")
		}
	})
}

func TestBreakGlassIssueBodyDecodesTheExpiryAsUTC(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("bounded-expiry"))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(breakGlassIssueBody, `"policyVersion":7`, `"policyVersion":7,"expiresAt":"2030-01-01T00:10:00Z"`, 1)
	request, err := breakGlassIssueTestDecode(body, key)
	want := time.Date(2030, 1, 1, 0, 10, 0, 0, time.UTC)
	if err != nil || !request.ExpiresAt.Equal(want) || request.ExpiresAt.Location() != time.UTC {
		t.Fatal("expiry did not decode as the exact UTC instant", err, request.ExpiresAt)
	}
	if plain, err := breakGlassIssueTestDecode(breakGlassIssueBody, key); err != nil || !plain.ExpiresAt.IsZero() {
		t.Fatal("omitted expiry did not select the full bound", err)
	}
}
