package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func privacyExportCancelWire(cookie string) *identityhttp.WireOperation {
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	intent := object(map[string]any{"jobID": id, "expectedVersion": version}, "jobID", "expectedVersion")
	result := object(map[string]any{
		"status":        enum("cancelled", "expired", "failed"),
		"erasureStatus": enum("not-required", "erasure-pending", "erasure-outcome-unknown", "erased", "retained-encrypted-under-hold"),
		"erasureOperation": object(map[string]any{
			"operationID": id, "generation": version, "reconciliationRequired": map[string]any{"type": "boolean"},
		}, "operationID", "generation", "reconciliationRequired"),
	}, "status", "erasureStatus")
	failure := content(object(map[string]any{"error": map[string]any{"type": "string"}}, "error"))
	responses := map[string]any{"200": map[string]any{
		"description": "Acknowledged download denial. Retained cleanup state is separate and pending does not assert erasure.",
		"content":     content(result),
	}}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted response with no archive or cleanup identity.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	for _, status := range []string{"400", "403"} {
		responses[status].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{
		"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}},
	}
	const schemeName = "PrivacyExportCancelCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": privacyExportCancelOperation,
		"description": "Cancel the exact export incarnation over HTTPS using the original fresh password cookie and stored CSRF token. Idempotency-Key is forbidden.",
		"parameters": []any{
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"requestBody": map[string]any{"required": true, "content": content(intent)},
		"responses":   responses, "security": []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
