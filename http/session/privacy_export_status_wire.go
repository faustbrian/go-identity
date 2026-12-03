package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func privacyExportStatusWire(cookie string) *identityhttp.WireOperation {
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	contributor := object(map[string]any{
		"owner":          map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"status":         enum("completed", "omitted", "failed"),
		"digest":         map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"},
		"omissionReason": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
	}, "owner", "status", "digest")
	success := object(map[string]any{
		"status":        enum("queued", "running", "ready", "failed", "expired", "cancelled"),
		"version":       version,
		"objectState":   enum("staging", "sealed", "published", "erasure-pending", "erasure-outcome-unknown", "erased", "retained-encrypted-under-hold"),
		"contributors":  map[string]any{"type": "array", "maxItems": 128, "items": contributor},
		"expiresAt":     map[string]any{"type": "string", "format": "date-time"},
		"erasureStatus": enum("not-required", "erasure-pending", "erasure-outcome-unknown", "erased", "retained-encrypted-under-hold"),
		"erasureOperation": object(map[string]any{
			"operationID": id, "generation": version, "reconciliationRequired": map[string]any{"type": "boolean"},
		}, "operationID", "generation", "reconciliationRequired"),
	}, "status", "version", "contributors", "erasureStatus")
	failure := content(object(map[string]any{"error": map[string]any{"type": "string"}}, "error"))
	responses := map[string]any{"200": map[string]any{
		"description": "Scoped primary observation. The retained version selects the same job incarnation; this response contains no download authority.",
		"content":     content(success),
	}}
	for _, status := range []string{"400", "401", "403", "404", "405", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without job or archive metadata.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	for _, status := range []string{"400", "403"} {
		responses[status].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{
		"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}},
	}
	const schemeName = "PrivacyExportStatusCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": privacyExportStatusOperation,
		"description": "Read the owner’s current export over HTTPS with the original fresh password cookie. If present, Origin must match. Idempotency-Key is forbidden.",
		"parameters": []any{
			map[string]any{"name": "jobID", "in": "query", "required": true, "schema": id},
			map[string]any{"name": "Origin", "in": "header", "required": false, "schema": map[string]any{"type": "string", "maxLength": 2048}},
		},
		"responses": responses, "security": []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
