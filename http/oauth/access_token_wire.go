package oauthhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

const providerAccessTokenOperation = "identity.account.access-token"

func providerAccessTokenWire(cookie string, origin identityhttp.Origin) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	header := func(name string, schema any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": content(schema)}
	}
	failure := func(code string) map[string]any {
		return object([]string{"error"}, map[string]any{"error": map[string]any{"const": code}})
	}
	locatedFailure := func(code string, required []string) map[string]any {
		return object(required, map[string]any{"error": map[string]any{"const": code}, "commandID": text(22, 22)})
	}
	scopes := map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": text(1, 128)}
	request := object([]string{"accountID", "scopes", "refresh"}, map[string]any{
		"accountID": text(1, 128), "scopes": scopes, "refresh": map[string]any{"const": "stored_only"},
	})
	result := object([]string{"accessToken", "expiresAt", "scopes", "completion"}, map[string]any{
		"accessToken": text(1, 32768), "expiresAt": map[string]any{"type": "string", "format": "date-time"},
		"scopes": scopes, "completion": map[string]any{"const": "committed"},
	})
	responses := map[string]any{
		"200": response("Access-only credential from the original eligible stored grant.", result),
		"400": response("Invalid request.", failure("invalid_request")),
		"403": response("Access denied.", failure("denied")),
		"202": response("The original outcome is not known yet (unknown) or its command is still running (in_progress); repeat the same request.", map[string]any{
			"oneOf": []any{locatedFailure("unknown", []string{"error", "commandID"}), locatedFailure("in_progress", []string{"error", "commandID"})},
		}),
		"409": response("The original request conflicts.", locatedFailure("conflict", []string{"error"})),
		"429": response("The shared provider budget is exhausted.", failure("rate_limited")),
		"503": response("An outage with no known outcome.", failure("unavailable")),
	}
	responses["200"].(map[string]any)["headers"] = map[string]any{
		"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}},
	}
	for _, status := range []string{"202", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{
			"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}},
		}
	}
	const schemeName = "ProviderAccessTokenSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": providerAccessTokenOperation,
		"description": "Read an owned stored access token with its exact granted scopes and original expiry. This operation never contacts the provider or returns refresh credentials.",
		"parameters":  []any{header("Origin", map[string]any{"const": origin}), header("X-CSRF-Token", text(43, 43)), header("Idempotency-Key", text(1, 256))},
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
		"requestBody": map[string]any{"required": true, "content": content(request)},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
