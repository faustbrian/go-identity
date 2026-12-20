package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func profileGetWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	version := map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,19}$", "maxLength": 20}
	variants := make([]any, 0, 5)
	for _, variant := range []struct {
		kind  string
		value any
	}{
		{"string", map[string]any{"type": "string", "maxLength": 4096}},
		{"bool", map[string]any{"type": "boolean"}},
		{"int64", map[string]any{"type": "string", "maxLength": 20, "pattern": "^(0|-?[1-9][0-9]{0,18})$"}},
		{"time", map[string]any{"type": "string", "format": "date-time", "maxLength": 35}},
		{"string-list", map[string]any{"type": "array", "maxItems": 64, "items": map[string]any{"type": "string", "maxLength": 4096}}},
	} {
		variants = append(variants, object([]string{"name", "kind", "value"}, map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "kind": map[string]any{"type": "string", "const": variant.kind}, "value": variant.value}))
	}
	user := object([]string{"id", "name", "image", "version", "additionalFields"}, map[string]any{"id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "name": map[string]any{"type": "string", "maxLength": 256}, "image": map[string]any{"type": "string", "maxLength": 2048}, "version": version, "additionalFields": map[string]any{"type": "array", "maxItems": 123, "items": map[string]any{"oneOf": variants}}})
	success := object([]string{"user", "version"}, map[string]any{"user": user, "version": version})
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Current authorized no-store self-service projection.", success)}
	for status, code := range map[string]string{
		"400": "invalid_request", "403": "denied", "404": "not_found", "405": "method_not_allowed",
		"421": "misdirected_request", "429": "rate_limited", "503": "unavailable",
	} {
		responses[status] = response("No profile data returned.", object([]string{"error"}, map[string]any{
			"error": map[string]any{"type": "string", "const": code},
		}))
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{
		"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}},
	}
	const schemeName = "ProfileGetSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": profileGetOperation,
		"description": "Reads the current original-cookie subject profile. No tenant or subject input, alternate credentials, query, body, retry key or credential output.",
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
