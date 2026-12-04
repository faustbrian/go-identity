package oauthhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func accountListWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	row := object([]string{"accountID", "provider", "version"}, map[string]any{
		"accountID": text, "provider": text,
		"version": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)},
	})
	success := object([]string{"accounts"}, map[string]any{
		"accounts": map[string]any{"type": "array", "maxItems": 100, "items": row},
	})
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Complete, authorized no-store list. An empty list is valid.", success)}
	for status, code := range map[string]string{
		"400": "invalid_request", "403": "denied", "404": "not_found", "405": "method_not_allowed",
		"421": "misdirected_request", "429": "rate_limited", "503": "unavailable",
	} {
		responses[status] = response("No account data returned.", object([]string{"error"}, map[string]any{
			"error": map[string]any{"type": "string", "const": code},
		}))
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{
		"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}},
	}
	const schemeName = "LinkedAccountListSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": accountListOperation,
		"description": "Lists the original cookie user's linked accounts. No query, body, retry key, token disclosure, or provider call.",
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
