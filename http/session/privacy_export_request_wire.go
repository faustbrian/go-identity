package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func privacyExportRequestWire(cookie string, passwordMaximum uint64) *identityhttp.WireOperation {
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	intent := object(map[string]any{
		"scope": enum("subject"), "format": enum("identity-portable-json-v1"),
		"password": map[string]any{"type": "string", "minLength": 1, "maxLength": passwordMaximum, "writeOnly": true,
			"description": "Borrowed current password, only for this explicitly selected HTTP reauthentication profile. It is not export intent, proof or replay fingerprint; never echoed or persisted by the transport."},
	}, "scope", "format", "password")
	success := object(map[string]any{"commandID": id, "commitOutcome": enum("committed"), "jobID": id, "status": enum("queued")}, "commandID", "commitOutcome", "jobID", "status")
	observation := object(map[string]any{
		"commandID": id, "commitOutcome": enum("none", "not_committed", "committed", "unknown", "conflict", "in_progress"),
		"error": map[string]any{"type": "string"},
	}, "commitOutcome", "error")
	failure := content(map[string]any{"oneOf": []any{
		object(map[string]any{"error": map[string]any{"type": "string"}}, "error"), observation,
	}})
	responses := map[string]any{"200": map[string]any{"description": "Exact acknowledged queued admission; never publication, archive bytes or download authority.", "content": content(success)}}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted no-store denial. Known command observation is retained without job, content or download authority; retry only the same original key.", "content": failure}
	}
	for _, status := range []string{"400", "403"} {
		responses[status].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"],
			"text/plain": map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const schemeName = "PrivacyExportRequestCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": privacyExportRequestOperation,
		"description": "Explicit fresh ordinary password-browser variant. Original cookie, exact HTTPS Origin, stored CSRF and original singleton Idempotency-Key are required. Password is wire-only reauthentication input; native exact-key recovery precedes any replacement proof or Work. No versions, prepared intent, capability or caller-selected authority are accepted.",
		"parameters": []any{
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
			map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}},
		},
		"requestBody": map[string]any{"required": true, "content": content(intent)}, "responses": responses,
		"security": []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
