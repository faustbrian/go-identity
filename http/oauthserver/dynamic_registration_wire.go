package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func dynamicRegistrationWire() *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	array := func(minimum, maximum int, item any) map[string]any {
		return map[string]any{"type": "array", "minItems": minimum, "maxItems": maximum, "uniqueItems": true, "items": item}
	}
	metadata := map[string]any{
		"public": map[string]any{"type": "boolean"}, "redirect_uris": array(1, 16, text(1, 2048)),
		"grant_types":                array(2, 2, map[string]any{"type": "string", "enum": []string{"authorization_code", "refresh_token"}}),
		"response_types":             array(1, 1, map[string]any{"const": "code"}),
		"token_endpoint_auth_method": map[string]any{"type": "string", "enum": []string{"none", "client_secret_basic"}},
		"scope":                      text(1, 2063), "client_name": text(1, 256),
	}
	required := []string{"public", "redirect_uris", "grant_types", "response_types", "token_endpoint_auth_method", "scope", "client_name"}
	input := object(required, metadata)
	responseMetadata := make(map[string]any, len(metadata)+3)
	for key, value := range metadata {
		responseMetadata[key] = value
	}
	responseMetadata["client_id"] = text(1, 128)
	responseMetadata["client_secret"] = map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{43}$`}
	responseMetadata["client_secret_expires_at"] = map[string]any{"type": "integer", "const": 0}
	success := object(append([]string{"client_id"}, required...), responseMetadata)
	success["dependentRequired"] = map[string]any{"client_secret": []string{"client_secret_expires_at"}, "client_secret_expires_at": []string{"client_secret"}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "Bounded no-store RFC7591 registration response.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"201": response(success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request", "invalid_client_metadata", "invalid_redirect_uri"}, "401": {"invalid_token"},
		"403": {"https_required"}, "404": {"invalid_request", "not_found"}, "405": {"invalid_request", "method_not_allowed"}, "421": {"invalid_request", "misdirected_request"},
		"429": {"temporarily_unavailable"}, "503": {"temporarily_unavailable", "unavailable"},
	} {
		responses[status] = response(object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
	}
	responses["401"].(map[string]any)["headers"] = map[string]any{"WWW-Authenticate": map[string]any{"schema": map[string]any{"const": `Bearer realm="oauth2", error="invalid_token"`}}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": `^[0-9]+$`}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": dynamicRegistrationOperation, "security": []any{map[string]any{"OAuthRegistrationInitialBearer": []string{}}},
		"description": "Explicitly enabled RFC7591 browser registration using one initial access Bearer on exact issuer HTTPS. Public presence is mandatory; false selects confidential Basic. Native owns configured owner/audience/version, token expiry, current policy, atomic consumption and immutable command identity. No cookie, CSRF, proprietary idempotency header, RFC7592 credentials or management route.",
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": input}}}, "responses": responses,
	})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "OAuthRegistrationInitialBearer", Definition: []byte(`{"type":"http","scheme":"bearer","description":"Expiring native owner/audience/version-bound single-use initial access token."}`)}}}
}
